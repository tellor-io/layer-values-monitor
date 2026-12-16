"""Values monitor."""

import asyncio
import json
import logging
import os
import random
import time
from collections import Counter, defaultdict
from collections.abc import Awaitable, Callable
from typing import Any

from layer_values_monitor.alert_state import get_alert_state_tracker
from layer_values_monitor.bridge_ledger import (
    STATUS_BAD,
    STATUS_GOOD,
    STATUS_UNVERIFIED,
    get_bridge_ledger,
    get_reconcile_interval,
)
from layer_values_monitor.bridge_networks import resolve_bridge_chain_id, resolve_contract_address
from layer_values_monitor.catchup import (
    HeightTracker,
    get_current_height,
    process_missed_blocks,
    query_block_events,
    send_catchup_alert,
)
from layer_values_monitor.config_watcher import ConfigWatcher
from layer_values_monitor.constants import DENOM
from layer_values_monitor.custom_types import (
    AggregateReport,
    Metrics,
    Msg,
    NewReport,
    PendingPause,
    PowerThresholds,
    Reporter,
    ReporterQueryResponse,
    ReportKey,
)
from layer_values_monitor.discord import bridge_ledger_alert, deprecated_query_type_alert, generic_alert
from layer_values_monitor.dispute import (
    determine_dispute_category,
    determine_dispute_fee,
    equality_dispute_category,
    is_disputable,
)
from layer_values_monitor.logger import console_logger
from layer_values_monitor.saga_contract import SagaContractManager
from layer_values_monitor.telliot_feeds import (
    CacheResult,
    extract_query_info,
    fetch_value_cached,
    get_feed,
    get_price_cache,
    get_query,
)
from layer_values_monitor.trb_bridge import (
    decode_query_data,
    decode_report_value,
    get_bridge_verdict,
    make_provider_builder,
)
from layer_values_monitor.utils import add_to_table, decode_hex_value

import aiohttp
import websockets
from web3 import Web3

DEFAULT_OPERATIONAL_SUMMARY_INTERVAL_SECONDS = 300.0
# The node may still be settling right after a subscribe; probe the tip a few times before giving up.
CATCHUP_HEIGHT_PROBE_ATTEMPTS = 3
CATCHUP_HEIGHT_PROBE_DELAY_SECONDS = 1.0
SUBSCRIPTION_MAX_ATTEMPTS = 3
# Empty ACKs return in milliseconds at any block time. 30s only matters when a
# node confirms the subscription with the first matching event instead of an
# empty ACK (up to one report cycle at ~10s blocks). Fast <2s blocks still ACK
# immediately, so this does not delay startup.
SUBSCRIPTION_ACK_TIMEOUT_SECONDS = 30.0
SUBSCRIPTION_RETRY_DELAY_SECONDS = 1.0
# CometBFT websocket defaults: readWait=30s, pingPeriod=27s, writeWait=10s.
# ping_timeout must exceed pingPeriod so a delayed pong cannot kill the socket.
# These values are independent of Layer block time.
WS_PING_INTERVAL_SECONDS = 20.0
WS_PING_TIMEOUT_SECONDS = 60.0
# Height-advance is the primary flush trigger. This timeout has two jobs: it
# splits a same-height burst if wall-clock processing is delayed, and it bounds
# how long the last batch of a quiet period waits without a next event to
# trigger the flush. It must be greater than one reporting cycle at slow block
# times (~2 * 10.4s) so a 20s idle gap does not flush the first reports of a
# new height. At <2s blocks, the next reporting height still arrives in ~3.2s
# and flushes via height-advance, so this timeout never delays those batches.
BATCH_TIMEOUT_SECONDS = 30.0
MAX_BATCH_SIZE = 25
# NewBlock frames carry the whole block; the websockets default (1 MiB) closes the socket with 1009.
WS_MAX_MESSAGE_BYTES = 64 * 1024 * 1024


class WebSocketSubscriptionError(RuntimeError):
    """Raised when WebSocket subscriptions cannot be established."""


def _get_float_env(env_var: str, default: float) -> float:
    """Read a float from the environment."""
    configured_value = os.getenv(env_var)
    if configured_value is None:
        return default

    try:
        return float(configured_value)
    except ValueError:
        return default


OPERATIONAL_SUMMARY_INTERVAL_SECONDS = _get_float_env(
    "LVM_OPERATIONAL_SUMMARY_INTERVAL_SECONDS",
    DEFAULT_OPERATIONAL_SUMMARY_INTERVAL_SECONDS,
)

# CometBFT can stop delivering events to an established subscription while the
# socket stays open and pings keep answering (observed as an event-bus wedge on
# lab chains). The tm.event='NewBlock' heartbeat makes silence meaningful: if
# no message of any kind arrives for this many seconds AND the chain height
# advanced past the last block we actually delivered, the stream is wedged and
# the socket is force-reconnected (catch-up replays the gap). A chain that
# genuinely halted stays reconnected instead of churning. 0 disables.
WS_STALL_TIMEOUT_SECONDS = _get_float_env("WS_STALL_TIMEOUT_SECONDS", 60.0)


def _format_report_group_label(report: NewReport) -> str:
    """Return a compact label for operational report summaries."""
    query_type = report.query_type
    if query_type.lower() != "spotprice":
        return query_type

    try:
        query_obj = get_query(report.query_data)
        if query_obj and hasattr(query_obj, "asset") and hasattr(query_obj, "currency"):
            return f"{query_obj.asset.lower()}/{query_obj.currency.lower()}"
    except Exception:
        pass

    return query_type


def _format_report_batch_summary(reports_collections: dict[str, list[NewReport]]) -> str:
    """Format a detailed single-batch summary for debug logs."""
    summaries = []
    for reports in reports_collections.values():
        if not reports:
            continue
        summaries.append(f"{len(reports)} {_format_report_group_label(reports[0])}")

    return ", ".join(summaries)


async def _subscribe_to_queries(
    websocket: Any,
    queries: list[str],
    q: asyncio.Queue,
    logger: logging.Logger,
    *,
    max_attempts: int = SUBSCRIPTION_MAX_ATTEMPTS,
    ack_timeout: float = SUBSCRIPTION_ACK_TIMEOUT_SECONDS,
    retry_delay: float = SUBSCRIPTION_RETRY_DELAY_SECONDS,
) -> None:
    """Subscribe to all queries and require a successful response for each."""
    pending_queries = dict(enumerate(queries, 1))
    last_errors: dict[int, str] = {}

    for attempt in range(1, max_attempts + 1):
        awaiting_response = set(pending_queries)
        attempt_errors: dict[int, str] = {}

        for query_id, query in pending_queries.items():
            message = json.dumps({"jsonrpc": "2.0", "method": "subscribe", "id": query_id, "params": {"query": query}})
            await websocket.send(message)
            logger.debug(f"Sent subscription {query_id} (attempt {attempt}/{max_attempts}): {query}")

        try:
            async with asyncio.timeout(ack_timeout):
                while awaiting_response:
                    response = await websocket.recv()
                    try:
                        parsed_response = json.loads(response)
                    except (json.JSONDecodeError, TypeError) as e:
                        logger.warning(f"Invalid WebSocket response while subscribing: {e}")
                        continue

                    response_id = parsed_response.get("id")
                    if response_id not in awaiting_response:
                        await q.put(parsed_response)
                        continue

                    awaiting_response.remove(response_id)
                    error = parsed_response.get("error")
                    if error is not None:
                        attempt_errors[response_id] = str(error)
                        continue

                    if "result" not in parsed_response:
                        attempt_errors[response_id] = f"missing result: {parsed_response}"
                        continue

                    # Some servers may deliver the first event instead of a separate
                    # empty acknowledgement. Preserve that event for normal processing.
                    if parsed_response["result"] not in ({}, None):
                        await q.put(parsed_response)
                    logger.info(f"WebSocket subscription confirmed: {pending_queries[response_id]}")
        except TimeoutError:
            for query_id in awaiting_response:
                attempt_errors[query_id] = f"no acknowledgement within {ack_timeout:g}s"

        if not attempt_errors:
            return

        last_errors = attempt_errors
        pending_queries = {query_id: pending_queries[query_id] for query_id in attempt_errors}
        failure_summary = "; ".join(f"{pending_queries[query_id]}: {error}" for query_id, error in attempt_errors.items())
        logger.error(f"WebSocket subscription attempt {attempt}/{max_attempts} failed: {failure_summary}")

        if attempt < max_attempts:
            await asyncio.sleep(retry_delay)

    final_summary = "; ".join(f"{pending_queries[query_id]}: {error}" for query_id, error in last_errors.items())
    raise WebSocketSubscriptionError(
        f"Failed to establish WebSocket subscriptions after {max_attempts} attempts: {final_summary}"
    )


class OperationalSummary:
    """Collect normal-operation report counts and emit periodic summaries."""

    def __init__(self, interval_seconds: float = OPERATIONAL_SUMMARY_INTERVAL_SECONDS) -> None:
        """Initialize summary counters."""
        self.interval_seconds = interval_seconds
        self.last_logged_at = time.time()
        self.report_count = 0
        self.heights: set[int | str] = set()
        self.query_counts: Counter[str] = Counter()

    def record_report_batch(self, height: int | str | None, reports_collections: dict[str, list[NewReport]]) -> None:
        """Record a processed batch of new reports."""
        if height is not None:
            self.heights.add(height)

        for reports in reports_collections.values():
            if not reports:
                continue
            label = _format_report_group_label(reports[0])
            count = len(reports)
            self.query_counts[label] += count
            self.report_count += count

    def maybe_log(self, logger: logging.Logger, now: float | None = None) -> None:
        """Log a compact operational summary once enough time has elapsed."""
        now = now if now is not None else time.time()
        if self.report_count == 0 or now - self.last_logged_at < self.interval_seconds:
            return

        query_summary = ", ".join(f"{label}={count}" for label, count in self.query_counts.most_common())
        logger.info(
            f"Processed {self.report_count} reports across {len(self.heights)} heights"
            f"{f': {query_summary}' if query_summary else ''}"
        )
        self.report_count = 0
        self.heights.clear()
        self.query_counts.clear()
        self.last_logged_at = now


async def _flush_new_report_batch(
    reports_collections: dict[str, list[NewReport]],
    current_height: int | None,
    new_reports_q: asyncio.Queue,
    summary: OperationalSummary,
    logger: logging.Logger,
    *,
    reason: str,
) -> None:
    """Queue a batch of new reports and record normal-operation summary stats."""
    if not reports_collections:
        return

    collected_height = current_height if current_height is not None else "unknown"
    batch_summary = _format_report_batch_summary(reports_collections)
    logger.debug(f"Processing reports from height {collected_height} ({reason}): {batch_summary}")
    summary.record_report_batch(collected_height, reports_collections)
    summary.maybe_log(logger)

    await new_reports_q.put(dict(reports_collections))
    reports_collections.clear()


def format_dict_value(d: dict) -> str:
    """Format dict values for compact terminal display.

    Used for TRBBridge and other dict-based report values.
    Truncates long addresses to first 6 + last 4 characters.

    Args:
        d: Dictionary to format

    Returns:
        Formatted string like "{key1=value1, key2=value2, ...}"

    Example:
        >>> format_dict_value({"eth_address": "0xe4746dd0b7d785766405fcf909953ce4f50fb534", "amount": "10000"})
        "{eth_address=0xe474...b534, amount=10000}"

    """
    if not d:
        return "{}"

    # Format each field compactly
    items = []
    for key, value in d.items():
        # Truncate long addresses for readability
        if isinstance(value, str) and (
            key.lower().endswith("address") or key.lower().endswith("addr") or value.startswith("0x")
        ):
            # Show first 6 and last 4 chars of addresses
            if len(value) > 12:
                formatted_value = f"{value[:6]}...{value[-4:]}"
            else:
                formatted_value = value
        else:
            formatted_value = str(value)

        items.append(f"{key}={formatted_value}")

    return "{" + ", ".join(items) + "}"


async def query_reporters(uri: str, logger: logging.Logger) -> ReporterQueryResponse | None:
    """Query all reporters and calculate total non-jailed power.

    Args:
        uri: RPC endpoint URI (e.g., "localhost:26657")
        logger: Logger instance

    Returns:
        ReporterQueryResponse with reporters list and total non-jailed power, or None if query fails

    """
    rpc_url = f"http://{uri}"

    # Query reporters using ABCI query
    payload = {
        "jsonrpc": "2.0",
        "method": "abci_query",
        "params": {"path": "/layer.reporter.Query/Reporters", "data": "", "prove": False},
        "id": 1,
    }

    try:
        async with aiohttp.ClientSession() as session:
            async with session.post(rpc_url, json=payload) as response:
                if response.status == 200:
                    data = await response.json()

                    if "error" in data:
                        logger.error(f"RPC error querying reporters: {data['error']}")
                        return None

                    result = data.get("result")
                    if not result or "response" not in result:
                        logger.error("Invalid response structure when querying reporters")
                        return None

                    # The response.value contains base64 encoded protobuf data
                    # For now, we'll try a different approach using REST API if available
                    logger.debug("Trying alternative approach to query reporters...")
                    return await query_reporters_rest(uri, logger)

    except Exception as e:
        logger.error(f"Failed to query reporters via RPC: {e}")
        return None


async def query_reporters_rest(uri: str, logger: logging.Logger) -> ReporterQueryResponse | None:
    """Query reporters using REST API endpoint.

    Args:
        uri: Base URI (e.g., "localhost:26657")
        logger: Logger instance

    Returns:
        ReporterQueryResponse with reporters list and total non-jailed power, or None if query fails

    """
    # Try common REST API ports
    rest_ports = ["1317", "1316", "26617"]
    base_host = uri.split(":")[0] if ":" in uri else uri

    for port in rest_ports:
        rest_url = f"http://{base_host}:{port}/layer/reporter/reporters"

        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(rest_url, timeout=aiohttp.ClientTimeout(total=10)) as response:
                    if response.status == 200:
                        data = await response.json()
                        return parse_reporters_response(data, logger)

        except Exception as e:
            logger.debug(f"Failed to query reporters via REST on port {port}: {e}")
            continue

    logger.error("Failed to query reporters via all available methods")
    return None


def parse_reporters_response(data: dict[str, Any], logger: logging.Logger) -> ReporterQueryResponse | None:
    """Parse the reporters query response and calculate total non-jailed power.

    Args:
        data: Response data from reporters query
        logger: Logger instance

    Returns:
        ReporterQueryResponse with parsed reporters and total power

    """
    try:
        reporters_data = data.get("reporters", [])
        reporters = []
        total_non_jailed_power = 0

        for reporter_data in reporters_data:
            address = reporter_data.get("address", "")
            power = int(reporter_data.get("power", "0"))

            # Check if reporter is jailed
            metadata = reporter_data.get("metadata", {})
            jailed = metadata.get("jailed", False)
            moniker = metadata.get("moniker", "")

            reporter = Reporter(address=address, power=power, jailed=jailed, moniker=moniker)
            reporters.append(reporter)

            # Add to total power if not jailed
            if not jailed:
                total_non_jailed_power += power

        logger.info(f"Queried {len(reporters)} reporters, total non-jailed power: {total_non_jailed_power}")

        return ReporterQueryResponse(reporters=reporters, total_non_jailed_power=total_non_jailed_power)

    except Exception as e:
        logger.error(f"Failed to parse reporters response: {e}")
        return None


def _block_has_new_report(block_events: dict[str, Any] | None) -> bool:
    """Return whether a block_results payload contains a new_report event."""
    if not block_events:
        return False
    for tx_result in block_events.get("txs_results") or []:
        for event in tx_result.get("events") or []:
            if event.get("type") == "new_report":
                return True
    return False


async def _replay_missed_blocks(uri: str, q: asyncio.Queue, logger: logging.Logger, height_tracker: HeightTracker) -> None:
    """Replay blocks from the catch-up cursor through the tip; never raises (the connection must survive).

    Runs after the subscription is live and before the receive loop, so replayed frames reach the queue in
    height order and blocks produced since the disconnect cannot fall between replay and subscription.
    """
    cursor = height_tracker.replay_cursor
    if cursor <= 0:
        return  # first-ever connection: nothing was missed
    # Live frames may advance last_height after a failed probe or a partial replay.
    height_tracker.remember_gap(cursor)
    try:
        current_height = None
        for attempt in range(1, CATCHUP_HEIGHT_PROBE_ATTEMPTS + 1):
            current_height = await get_current_height(uri)
            if current_height is not None:
                break
            if attempt < CATCHUP_HEIGHT_PROBE_ATTEMPTS:
                await asyncio.sleep(CATCHUP_HEIGHT_PROBE_DELAY_SECONDS)
        if current_height is None:
            logger.error(f"Catch-up skipped: could not get the chain height; blocks from {cursor} were not replayed")
            await send_catchup_alert(
                f"Could not get the chain height after reconnecting: reports from height {cursor} until now were "
                "NOT checked.",
                "⚠️ **CATCH-UP FAILED**",
                logger,
            )
            return

        missed_range = height_tracker.get_missed_range(current_height)
        if not missed_range:
            return
        start_height, end_height = missed_range
        total_missed = end_height - start_height + 1
        if start_height > cursor:
            skipped = f"{cursor}-{start_height - 1}"
            logger.warning(
                f"⚠️ CATCHUP LIMITED - processing only the last {height_tracker.max_catchup_blocks} blocks "
                f"({start_height}-{end_height}) to prevent stale price comparisons; skipping {skipped}"
            )
            await send_catchup_alert(
                f"Catch-up limit of {height_tracker.max_catchup_blocks} blocks exceeded: heights {skipped} were "
                f"NOT checked for reports (replaying {start_height}-{end_height}).",
                "⚠️ **CATCH-UP LIMITED**",
                logger,
            )
        else:
            logger.info(f"✅ Processing {total_missed} missed blocks ({start_height}-{end_height})")

        complete = await process_missed_blocks(uri, start_height, end_height, q, logger)
        if complete is False:  # the catch-up pass already alerted about unchecked heights
            return
        height_tracker.finish_replay(current_height)
        logger.info("✅ Catch-up processing completed successfully")
    except Exception as e:
        logger.error(f"Failed to process missed blocks (cursor {cursor}): {e}")
        await send_catchup_alert(
            f"Catch-up after reconnecting failed: reports from height {cursor} until now may NOT have been checked.",
            "⚠️ **CATCH-UP FAILED**",
            logger,
        )


async def listen_to_websocket_events(
    uri: str, queries: list[str], q: asyncio.Queue, logger: logging.Logger, height_tracker: HeightTracker
) -> None:
    """Connect to a layer websocket and fetch events, adding them to queue for monitoring.

    uri: address to chain (ie localhost:26657)
    queries: list of query strings to subscribe to
    q: queue to store raw response for later processing
    logger: logger instance
    height_tracker: height tracker to detect missed blocks
    """
    console_logger.info(f"🔌 Connecting to WebSocket at ws://{uri}/websocket...")

    ws_uri = f"ws://{uri}/websocket"
    retry_count = 0
    base_delay = 1
    max_delay = 60

    while True:
        try:
            if retry_count > 0:
                logger.info(f"WebSocket reconnection attempt {retry_count + 1}...")
            async with websockets.connect(
                ws_uri,
                ping_interval=WS_PING_INTERVAL_SECONDS,
                ping_timeout=WS_PING_TIMEOUT_SECONDS,
                max_size=WS_MAX_MESSAGE_BYTES,
            ) as websocket:
                # An event can double as the subscription acknowledgement. Keep those
                # frames away from the concurrent report consumer until replay finishes.
                early_frames = asyncio.Queue()
                try:
                    await _subscribe_to_queries(websocket, queries, early_frames, logger)
                except Exception:
                    # Preserve received events if the socket closes mid-handshake, while
                    # keeping the original gap eligible for the next connection.
                    if not early_frames.empty():
                        height_tracker.remember_gap(height_tracker.replay_cursor)
                        while not early_frames.empty():
                            await q.put(early_frames.get_nowait())
                    raise

                # Only report success after every subscription is confirmed.
                retry_count = 0
                console_logger.info("✅ Monitoring active")

                await _replay_missed_blocks(uri, q, logger, height_tracker)

                # Stall watchdog state. Any inbound message (including the
                # per-block NewBlock heartbeat) proves the stream is alive.
                last_message_time = time.monotonic()
                # A report in a block from before this subscription existed was not "missed" by it,
                # so the gap check only judges blocks after the first heartbeat of this connection.
                first_heartbeat_height: int | None = None

                async def _stall_watchdog() -> None:
                    """Force a reconnect when the socket is silent or the attribute stream is wedged.

                    Silence alone is ambiguous (a quiet period has no reports, a
                    halted chain has no blocks), so the silence is only judged a
                    wedge when an RPC height probe shows blocks past the last
                    NewBlock heartbeat. A stream that still delivers NewBlock can
                    hide a dead attribute subscription: if the tip is more than
                    two blocks ahead of the catch-up cursor, one older block in
                    that gap with a new_report means the subscription missed it.
                    The two-block cushion keeps the current height from looking
                    missed while its txs are still in the queue.
                    """
                    probe_interval = max(1.0, WS_STALL_TIMEOUT_SECONDS / 4)
                    while True:
                        await asyncio.sleep(probe_interval)
                        # Late binding is intended: the watchdog must see every
                        # update the recv loop makes to last_message_time.
                        idle_for = time.monotonic() - last_message_time  # noqa: B023
                        if idle_for < WS_STALL_TIMEOUT_SECONDS:
                            observed = height_tracker.last_observed_height
                            check_height = observed - 2
                            # Late binding is intended here too (see idle_for).
                            first_seen = first_heartbeat_height  # noqa: B023
                            if (
                                observed > height_tracker.last_height + 2
                                and first_seen is not None
                                and check_height > first_seen
                            ):
                                block_events = await query_block_events(uri, check_height, logger)
                                if _block_has_new_report(block_events):
                                    height_tracker.remember_gap(check_height)
                                    logger.warning(
                                        f"⚠️ Block {check_height} has a new_report the attribute subscription "
                                        f"missed (observed {observed}, catch-up cursor {height_tracker.last_height}); "
                                        "forcing reconnect"
                                    )
                                    await websocket.close()
                                    return
                            continue
                        current_height = await get_current_height(uri)
                        if current_height is None:
                            logger.warning(
                                f"WebSocket silent for {idle_for:.0f}s but height probe failed; keeping connection"
                            )
                            continue
                        if current_height > height_tracker.last_observed_height:
                            logger.warning(
                                f"⚠️ WebSocket silent for {idle_for:.0f}s while chain advanced to "
                                f"{current_height} (last observed block {height_tracker.last_observed_height}); "
                                "treating subscription as wedged and forcing reconnect"
                            )
                            await websocket.close()
                            return

                watchdog = asyncio.create_task(_stall_watchdog()) if WS_STALL_TIMEOUT_SECONDS > 0 else None
                try:
                    while True:
                        if early_frames.empty():
                            parsed_response = json.loads(await websocket.recv())
                        else:
                            parsed_response = early_frames.get_nowait()
                        last_message_time = time.monotonic()

                        result = parsed_response.get("result") or {}
                        if (result.get("data") or {}).get("type") == "tendermint/event/NewBlock":
                            # Heartbeat only: record the tip for the stall watchdog.
                            # The catch-up cursor stays where reports were actually queued.
                            try:
                                heartbeat_height = int(result["data"]["value"]["block"]["header"]["height"])
                            except (KeyError, ValueError, TypeError):
                                # Malformed frame: ignore it, keep the connection.
                                continue
                            if first_heartbeat_height is None:
                                first_heartbeat_height = heartbeat_height
                            height_tracker.observe(heartbeat_height)
                            continue

                        logger.debug(f"Raw WebSocket response: {json.dumps(parsed_response)[:500]}")

                        await q.put(parsed_response)
                finally:
                    if watchdog is not None:
                        watchdog.cancel()
                        try:
                            await watchdog
                        except asyncio.CancelledError:
                            pass

        except WebSocketSubscriptionError as e:
            logger.critical(f"Fatal WebSocket subscription failure: {e}", exc_info=True)
            raise
        except websockets.ConnectionClosed as e:
            logger.warning(f"WebSocket connection closed: {e}")
        except websockets.WebSocketException as e:
            logger.error(f"WebSocket error: {e}")
        except Exception as e:
            logger.error(f"Unexpected error: {e}", exc_info=True)

        logger.info("going through the retry phase since connection was closed")

        # Calculate delay with exponential backoff and jitter for reconnection
        delay = min(base_delay * (2**retry_count), max_delay)
        # Add jitter to prevent thundering herd problem
        jitter = random.uniform(0, 0.1 * delay)
        actual_delay = delay + jitter

        retry_count += 1
        logger.info(f"Reconnecting in {actual_delay:.2f} seconds (retry {retry_count})")
        await asyncio.sleep(actual_delay)


async def raw_data_queue_handler(
    raw_data_q: asyncio.Queue,
    new_reports_q: asyncio.Queue,
    agg_reports_q: asyncio.Queue | None,
    logger: logging.Logger,
    height_tracker: HeightTracker,
    max_iterations: float = float("inf"),  # use iterations var for testing purposes instead of using a while loop
) -> None:
    """Process raw WebSocket data and route to appropriate queues.

    Handles both new reports and aggregate reports from the same WebSocket stream.
    New reports are collected by height and sent to new_reports_q.
    Aggregate reports are sent directly to agg_reports_q.
    """
    iterations = 0
    reports_collections: dict[str, list[NewReport]] = {}
    seen: dict[int, set[ReportKey]] = defaultdict(set)
    for key in height_tracker.completed:
        seen[key[0]].add(key)
    dedup_window = max(100, 2 * height_tracker.max_catchup_blocks)
    # current height being collected for - start as None to detect first height
    current_height = None
    last_batch_time = time.time()
    operational_summary = OperationalSummary()
    while iterations < max_iterations:
        # Bound the wait when a batch is pending: the timeout expiring is itself
        # the flush trigger, so the last report of a quiet period is inspected
        # within BATCH_TIMEOUT_SECONDS instead of waiting for the next event.
        batch_deadline = None
        if reports_collections:
            batch_deadline = max(0.0, last_batch_time + BATCH_TIMEOUT_SECONDS - time.time())
        try:
            if raw_data_q.empty() or batch_deadline == 0:
                raw_data = await asyncio.wait_for(raw_data_q.get(), timeout=batch_deadline)
            else:
                raw_data = raw_data_q.get_nowait()
        except TimeoutError:
            if reports_collections:
                await _flush_new_report_batch(
                    reports_collections,
                    current_height,
                    new_reports_q,
                    operational_summary,
                    logger,
                    reason="idle timeout",
                )
                last_batch_time = time.time()
            continue
        iterations += 1
        raw_data_q.task_done()
        if raw_data is None:
            break

        result: dict[str, Any] = raw_data.get("result")

        if result is None:
            continue

        # Skip subscription acknowledgments (empty result)
        if result == {}:
            continue

        # Filter out duplicate events: Tendermint sends the same aggregate reports in both
        # 'NewBlock' and 'NewBlockEvents'. We only process 'NewBlockEvents' to avoid duplicates.
        data = result.get("data", {})
        event_type = data.get("type")
        if event_type == "tendermint/event/NewBlock":
            continue

        events = result.get("events")
        if events is None:
            continue

        # Determine event type by presence of keys
        is_new_report = "new_report.query_id" in events
        is_agg_report = "aggregate_report.query_id" in events or "aggregate_report.aggregate_power" in events

        if is_new_report:
            try:
                # get current height from event
                height = events["tx.height"][0]
                height = int(height)
                tx_hash = events["tx.hash"][0]
                # A tx can carry several reports: the new_report.* lists are parallel, one entry per report.
                field_names = (
                    "query_type",
                    "query_data",
                    "query_id",
                    "value",
                    "aggregate_method",
                    "cyclelist",
                    "reporter_power",
                    "reporter",
                    "timestamp",
                    "meta_id",
                )
                fields = [events[f"new_report.{name}"] for name in field_names]
                if len({len(values) for values in fields}) != 1:
                    # Never pair a value with the wrong reporter: drop the whole frame.
                    lengths = {name: len(values) for name, values in zip(field_names, fields, strict=True)}
                    logger.warning(f"misaligned new_report lists at height {height}, ignoring frame: {lengths}")
                    continue
                frame_reports = [
                    NewReport(
                        query_type=values[0],
                        query_data=values[1],
                        query_id=values[2],
                        value=values[3],
                        aggregate_method=values[4],
                        cyclelist=values[5],
                        power=values[6],
                        reporter=values[7],
                        timestamp=values[8],
                        meta_id=values[9],
                        tx_hash=tx_hash,
                        height=height,
                    )
                    for values in zip(*fields, strict=True)
                ]
            except (KeyError, IndexError, ValueError) as e:
                logger.warning(f"malformed new_report returned by websocket: {e.__str__()}")
                continue

            for report in frame_reports:
                # Process previous height's reports
                if current_height is not None and height > current_height:
                    # Keep a window of recent keys: replayed heights can also arrive live, after newer ones.
                    while seen and (oldest := min(seen)) < height - dedup_window:
                        del seen[oldest]
                    if len(reports_collections) > 0:
                        await _flush_new_report_batch(
                            reports_collections,
                            current_height,
                            new_reports_q,
                            operational_summary,
                            logger,
                            reason="height advanced",
                        )

                    current_height = height
                    height_tracker.update(height)
                    # Timeout measures time spent collecting *this* height, not the
                    # idle gap since the last flush. Resetting here keeps <2s and
                    # ~10s block times on the same path: height-advance flushes,
                    # BATCH_TIMEOUT does not fire just because the next reports
                    # arrived after a longer block interval.
                    last_batch_time = time.time()

                # if first report, set current height
                elif current_height is None:
                    current_height = height
                    height_tracker.update(height)
                    last_batch_time = time.time()

                report_event_key = report.event_key
                if report_event_key in seen[height]:
                    continue

                seen[height].add(report_event_key)
                height_tracker.queued(height)
                logger.debug(f"Detected new_report event with query_id: {report.query_id[:16]}")

                # add the current report to the collection (for current height only)
                reports_collected = reports_collections.get(report.query_id, None)
                if reports_collected is None:
                    reports_collections[report.query_id] = [report]
                else:
                    reports_collections[report.query_id].append(report)

                # check for other batching conditions (size/timeout) after adding report
                should_process = False

                # Batch size threshold reached
                if len(reports_collections) >= MAX_BATCH_SIZE:
                    should_process = True
                    logger.debug(f"batch size limit ({len(reports_collections)} >= {MAX_BATCH_SIZE})")

                # Timeout reached
                elif time.time() - last_batch_time > BATCH_TIMEOUT_SECONDS:
                    should_process = True
                    logger.debug(f"timeout ({time.time() - last_batch_time:.1f}s > {BATCH_TIMEOUT_SECONDS}s)")

                if should_process and len(reports_collections) > 0:
                    await _flush_new_report_batch(
                        reports_collections,
                        current_height,
                        new_reports_q,
                        operational_summary,
                        logger,
                        reason="batch threshold",
                    )
                    last_batch_time = time.time()

        elif is_agg_report and agg_reports_q is not None:
            # This ensures new reports are processed for disputes even when aggregate arrives at same height
            if len(reports_collections) > 0:
                await _flush_new_report_batch(
                    reports_collections,
                    current_height,
                    new_reports_q,
                    operational_summary,
                    logger,
                    reason="aggregate report",
                )

            try:
                height = current_height

                agg_report = AggregateReport(
                    query_id=events["aggregate_report.query_id"][0],
                    query_data=events["aggregate_report.query_data"][0],
                    value=events["aggregate_report.value"][0],
                    aggregate_power=events["aggregate_report.aggregate_power"][0],
                    micro_report_height=events["aggregate_report.micro_report_height"][0],
                    height=height,
                )

                # Track height for missed block detection
                if height:
                    height_tracker.update(height)

                await agg_reports_q.put(agg_report)
            except (KeyError, IndexError) as e:
                logger.warning(f"malformed aggregate_report returned by websocket: {e.__str__()}")
                continue
        else:
            # Unknown or not interested
            continue

    # Cleanup: Process any remaining reports before function exits
    if len(reports_collections) > 0:
        await _flush_new_report_batch(
            reports_collections,
            current_height,
            new_reports_q,
            operational_summary,
            logger,
            reason="cleanup",
        )


async def inspect_reports(
    reports: list[NewReport],
    disputes_q: asyncio.Queue,
    config_watcher: ConfigWatcher,
    logger: logging,
    height_tracker: HeightTracker | None = None,
) -> bool:
    """Fetch value for a query id and check it against the list of reports' values and determine if any are disputable.

    Return True only for a completed inspection or an intentional terminal alert.

    reports: list of new_reports for a query id
    disputes_q: the queue to add disputes to for dispute processing
    config_watcher: live config for query ids threshold settings
    """
    if len(reports) == 0:
        return True
    query_data = reports[0].query_data
    query_id = reports[0].query_id
    query_type = reports[0].query_type

    # Check if query type is supported
    if not config_watcher.is_supported_query_type(query_type):
        # Extract asset pair if possible for better logging
        asset_pair = "Unknown"
        try:
            query_obj = get_query(query_data)
            if query_obj and hasattr(query_obj, "asset") and hasattr(query_obj, "currency"):
                asset_pair = f"{query_obj.asset}/{query_obj.currency}"
        except Exception:
            pass

        # Send Discord alert for unknown query type
        await send_unsupported_query_alert(
            query_id,
            query_type,
            asset_pair,
            reports[0],
            logger,
            description=f"⚠️ **QUERY TYPE NOT IN LVM CONFIGS ({query_type.upper()})**",
            try_decode=False,
        )
        return True

    # Check if query type is deprecated (e.g., TRBBridge V1 after V2 upgrade)
    if config_watcher.is_deprecated_query_type(query_type):
        logger.warning(f"🚨 Deprecated query type '{query_type}' report detected!")
        for report in reports:
            deprecated_query_type_alert(
                query_type=query_type,
                query_id=query_id,
                report_value=report.value,
                reporter=report.reporter,
                tx_hash=report.tx_hash,
            )
        return True

    # Get metrics configuration using new method
    metrics = config_watcher.get_metrics_for_query(query_id, query_type)
    if metrics is None:
        logger.error(f"Unable to get metrics for query {query_id[:16]}... of type {query_type}")
        return False

    # Branch based on query type - each type has its own inspection path
    logger.debug(f"Routing to {query_type} inspection path")

    if query_type.lower() == "spotprice":
        return await inspect_spotprice_path(
            reports, disputes_q, config_watcher, query_id, query_data, query_type, metrics, logger, height_tracker
        )
    elif query_type.lower() == "evmcall":
        return await inspect_evmcall_path(reports, disputes_q, query_id, query_data, metrics, logger, height_tracker)
    elif query_type.lower() in ("trbbridge", "trbbridgev2"):
        return await inspect_trbbridge_path(
            reports, disputes_q, query_id, metrics, logger, query_type=query_type, height_tracker=height_tracker
        )
    else:
        logger.error(f"❌ No inspection path defined for query type: {query_type}")
        return False


# ====================================================================================
# QUERY TYPE SPECIFIC INSPECTION PATHS
# ====================================================================================


async def inspect_spotprice_path(
    reports: list[NewReport],
    disputes_q: asyncio.Queue,
    config_watcher: ConfigWatcher,
    query_id: str,
    query_data: str,
    query_type: str,
    metrics: Metrics,
    logger: logging,
    height_tracker: HeightTracker | None = None,
) -> bool:
    """SpotPrice inspection path with 4 scenarios.

    1. In config AND in telliot → proceed normally
    2. In telliot but NOT in config → alert + proceed with global defaults
    3. NOT in telliot and NOT in config → alert + skip (foreign query)
    4. In config but NOT in telliot → NEW alert + skip (can't get trusted value).
    """
    logger.debug(f"🔍 SpotPrice inspection starting - QueryID: {query_id[:16]}..., {len(reports)} report(s)")

    # Step 1: Check if query is in our config
    has_specific_config = config_watcher.has_query_config(query_id, query_type)
    logger.debug(f" Query in config? {has_specific_config}")

    # Step 2: Check if query is in telliot catalog
    from telliot_feeds.queries.query_catalog import query_catalog

    catalog_entry = query_catalog.find(query_id=query_id)
    in_telliot = len(catalog_entry) > 0
    logger.debug(f"Query in telliot? {in_telliot}")

    # Step 3: Extract asset pair and decode value (for alerts)
    asset_pair = "Unknown"
    decoded_value = reports[0].value
    try:
        query_obj = get_query(query_data)
        if query_obj:
            if hasattr(query_obj, "asset") and hasattr(query_obj, "currency"):
                asset_pair = f"{query_obj.asset}/{query_obj.currency}"
                logger.debug(f"Extracted asset pair: {asset_pair}")
            try:
                decoded_value = query_obj.value_type.decode(bytes.fromhex(reports[0].value))
                logger.debug(f"Decoded value: {decoded_value}")
            except Exception as e:
                logger.debug(f"Failed to decode value: {e}")
    except Exception as e:
        logger.debug(f"Failed to get query object: {e}")

    # Step 4: Handle the 4 scenarios

    # Scenario 3: NOT in config AND NOT in telliot → Foreign query (SKIP)
    if not has_specific_config and not in_telliot:
        logger.warning(f"Foreign query - NOT in config AND NOT in telliot (query: {query_id[:16]}..., asset: {asset_pair})")
        description = f"⚠️ **QUERY NOT FOUND IN TELLIOT OR CONFIGS{f' ({asset_pair})' if asset_pair != 'Unknown' else ''}**"
        await send_unsupported_query_alert(
            query_id, query_type, asset_pair, reports[0], logger, description=description, try_decode=True
        )
        return True  # Foreign query handled by the unsupported-query alert.

    # Scenario 4: IN config but NOT in telliot → NEW ALERT (SKIP - can't get trusted value)
    elif has_specific_config and not in_telliot:
        logger.warning(f"Query in config but NOT in telliot (query: {query_id[:16]}..., asset: {asset_pair})")
        alert_msg = f"**QueryId:** {query_id}\n"
        alert_msg += f"**QueryType:** {query_type}\n"
        if asset_pair != "Unknown":
            alert_msg += f"**Asset pair:** {asset_pair}\n"
        alert_msg += f"**Value:** {decoded_value}\n"
        alert_msg += f"**Reporter:** {reports[0].reporter}\n"
        alert_msg += f"**Tx Hash:** {reports[0].tx_hash}\n"
        alert_msg += "**Status:** Cannot inspect - telliot unavailable for trusted value"

        logger.warning(f"Config-but-not-telliot alert:\n{alert_msg}")
        generic_alert(alert_msg, description="🆕 **QUERY IN CONFIG, BUT NOT TELLIOT**")
        return False  # Can't get trusted value from telliot

    # Scenario 2: NOT in config but IN telliot → Unconfigured query (PROCEED with global defaults)
    elif not has_specific_config and in_telliot:
        logger.warning(
            f"Query in telliot but NOT in config - proceeding with global defaults "
            f"(query: {query_id[:16]}..., asset: {asset_pair})"
        )
        # Check if this query type typically has per-query configs
        if config_watcher.has_specific_query_configs(query_type):
            # Log info message (don't send Discord alert - we'll alert on value discrepancy if needed)
            logger.warning(
                f"⚠️ Query found in telliot but not in config file - "
                f"QueryId: {query_id}, Asset: {asset_pair}, "
                f"Using global defaults (alert={metrics.alert_threshold}, warning={metrics.warning_threshold})"
            )
        # Fall through to proceed with inspection using global defaults
    else:
        # Scenario 1: IN config AND IN telliot → Normal path (PROCEED)
        logger.debug(f"Normal path - query in config AND telliot (query: {query_id[:16]}..., asset: {asset_pair})")

    # Step 5: Proceed with telliot inspection (for scenarios 1 and 2)
    logger.debug(f"Getting query object and feed for {query_id[:16]}...")
    query = get_query(query_data)
    if query is None:
        logger.error("Unable to get query object")
        return False

    feed = await get_feed(query_id, query, logger)
    if feed is None:
        logger.error("Unable to get feed")
        return False

    # Check for staleness
    cache = get_price_cache()
    cache_result = await cache.get_with_staleness(query_id, query_type)
    if cache_result and cache_result.is_stale:
        logger.warning(
            f"⚠️ STALE CACHE for {query_id[:16]}... - age: {cache_result.age_seconds:.1f}s "
            f"(threshold: {config_watcher.get_staleness_threshold(query_id, query_type):.1f}s)"
        )
        await cache.record_stale_seen(query_id)
        if not await cache.is_stale_alerted(query_id):
            await send_staleness_alert(query_id, query_type, asset_pair, cache_result, logger)
            await cache.mark_stale_alerted(query_id)
        else:
            logger.warning(f"Stale cache repeat alert suppressed for {query_id[:16]}... (5-min cooldown active)")
    elif await cache.should_send_recovery(query_id):
        await send_cache_recovery_alert(query_id, query_type, asset_pair, logger)
        await cache.mark_recovery_sent(query_id)

    # Use cached fetch to reduce API calls (e.g., CoinGecko)
    # Multiple reports for the same query_id will share the cached value
    logger.debug("Fetching trusted value from feed (with cache)...")
    result = await fetch_value_cached(feed, query_id, logger, query_type=query_type)

    if result is None:
        logger.error("Unable to fetch trusted value")
        return False
    trusted_value, _ = result

    logger.debug(f"Trusted value fetched: {trusted_value}")

    # Create fetcher lambda for immediate refresh when threshold is breached
    # Note: Uses force_refresh=True to bypass cache
    async def fetch_trusted_value() -> tuple[Any, Any]:
        return await fetch_value_cached(feed, query_id, logger, force_refresh=True, query_type=query_type)

    logger.debug(f"Inspecting {len(reports)} report(s)...")
    for r in reports:
        reported_value = query.value_type.decode(bytes.fromhex(r.value))
        logger.debug(f"Report - reporter: {r.reporter}, reported_value: {reported_value}, power: {r.power}")
        await inspect(
            r,
            reported_value,
            trusted_value,
            disputes_q,
            metrics,
            logger,
            query=query,
            trusted_value_fetcher=fetch_trusted_value,
        )
        if height_tracker:
            height_tracker.inspected([r.event_key])

    logger.debug(f"✅ SpotPrice inspection complete for {query_id[:16]}...")
    return True


async def inspect_evmcall_path(
    reports: list[NewReport],
    disputes_q: asyncio.Queue,
    query_id: str,
    query_data: str,
    metrics: Metrics,
    logger: logging,
    height_tracker: HeightTracker | None = None,
) -> bool:
    """EVMCall inspection path using telliot trusted lookup."""
    logger.debug(f"EVMCall inspection - QueryID: {query_id[:16]}...")
    query_type = "evmcall"

    # Get query object
    query = get_query(query_data)
    if query is None:
        logger.error("Unable to get query object for EVMCall")
        return False

    # Get feed
    feed = await get_feed(query_id, query, logger)
    if feed is None:
        logger.error("Unable to get feed for EVMCall")
        return False

    # Use cached fetch to reduce API calls
    logger.debug("Fetching trusted value from telliot feed (with cache)...")
    result = await fetch_value_cached(feed, query_id, logger, query_type=query_type)
    if result is None:
        logger.error("Unable to fetch trusted value from telliot")
        return False
    trusted_value_tuple, _ = result

    logger.debug(f"Trusted value fetched: {trusted_value_tuple}")

    # EVMCall returns (bytes_value, timestamp) tuple from telliot
    # We only need to compare the bytes value, not the timestamp
    if not isinstance(trusted_value_tuple, tuple) or len(trusted_value_tuple) != 2:
        logger.error(f"Expected tuple (value, timestamp) from EVMCall feed, got: {type(trusted_value_tuple)}")
        return False

    trusted_value_bytes = trusted_value_tuple[0]

    # Create fetcher lambda for immediate refresh when threshold is breached
    # Note: Uses force_refresh=True to bypass cache
    async def fetch_trusted_value() -> tuple[Any, Any] | None:
        refreshed = await fetch_value_cached(feed, query_id, logger, force_refresh=True, query_type=query_type)
        if refreshed is None:
            return None

        refreshed_value_tuple, refreshed_timestamp = refreshed
        if not isinstance(refreshed_value_tuple, tuple) or len(refreshed_value_tuple) != 2:
            logger.error(
                f"Expected tuple (value, timestamp) from refreshed EVMCall feed, got: {type(refreshed_value_tuple)}"
            )
            return None

        return refreshed_value_tuple[0], refreshed_timestamp

    logger.debug(f"Inspecting {len(reports)} EVMCall report(s)...")
    complete = True
    for r in reports:
        try:
            reported_value_tuple = query.value_type.decode(bytes.fromhex(r.value))

            # EVMCall format: (bytes_value, timestamp)
            # Extract just the bytes value for comparison
            if not isinstance(reported_value_tuple, tuple) or len(reported_value_tuple) != 2:
                logger.error(f"Expected tuple (value, timestamp) from EVMCall report, got: {type(reported_value_tuple)}")
                complete = False
                continue

            reported_value_bytes = reported_value_tuple[0]

            reported_hex = reported_value_bytes.hex() if isinstance(reported_value_bytes, bytes) else reported_value_bytes
            trusted_hex = trusted_value_bytes.hex() if isinstance(trusted_value_bytes, bytes) else trusted_value_bytes
            logger.debug(
                f"EVMCall Report - reporter: {r.reporter}, "
                f"reported_value: {reported_hex}, "
                f"reported_timestamp: {reported_value_tuple[1]}, "
                f"trusted_value: {trusted_hex}, "
                f"trusted_timestamp: {trusted_value_tuple[1]}, "
                f"power: {r.power}"
            )

            await inspect(
                r,
                reported_value_bytes,
                trusted_value_bytes,
                disputes_q,
                metrics,
                logger,
                query=query,
                trusted_value_fetcher=fetch_trusted_value,
            )
            if height_tracker:
                height_tracker.inspected([r.event_key])
        except Exception as e:
            logger.error(f"Failed to decode or inspect EVMCall report: {e}")
            complete = False

    logger.debug(f"✅ EVMCall inspection complete for {query_id[:16]}...")
    return complete


async def inspect_trbbridge_path(
    reports: list[NewReport],
    disputes_q: asyncio.Queue,
    query_id: str,
    metrics: Metrics,
    logger: logging,
    query_type: str = "trbbridge",
    height_tracker: HeightTracker | None = None,
) -> bool:
    """TRBBridge/TRBBridgeV2 inspection path."""
    label = query_type if query_type else "TRBBridge"
    logger.debug(f"{label} inspection - QueryID: {query_id[:16]}...")
    logger.debug(f"Inspecting {len(reports)} {label} report(s)...")

    env_var = "TRBBRIDGEV2_CONTRACT_ADDRESS" if query_type.lower() == "trbbridgev2" else "TRBBRIDGE_CONTRACT_ADDRESS"
    return await inspect_trbbridge_reports(
        reports, disputes_q, query_id, metrics, logger, contract_address_env=env_var, height_tracker=height_tracker
    )


async def new_reports_queue_handler(
    new_reports_q: asyncio.Queue,
    disputes_q: asyncio.Queue,
    config_watcher: ConfigWatcher,
    logger: logging,
    height_tracker: HeightTracker | None = None,
) -> None:
    """Handle new reports from the queue and process them."""
    reports_processed = 0
    cache_log_interval = 100  # Log cache stats every N reports

    def schedule_batch(batch: dict[str, list[NewReport]]) -> None:
        remaining = len(batch)
        if not remaining:
            new_reports_q.task_done()
            return

        async def inspect_group(group: list[NewReport]) -> None:
            nonlocal remaining
            try:
                # Several reports may share a feed. Save each before the next can block.
                member_tracker = height_tracker if len(group) > 1 else None
                handled = await inspect_reports(group, disputes_q, config_watcher, logger, member_tracker)
                if height_tracker and handled:
                    # Also covers routes that handle a whole group, such as an unsupported query alert.
                    height_tracker.inspected([r.event_key for r in group])
            except Exception:
                logger.exception("Report inspection failed")
            finally:
                remaining -= 1
                if not remaining:
                    new_reports_q.task_done()

        for group in batch.values():
            # Start locally without changing the loop's task factory. A cache hit can
            # finish inline. Track and drain only work that actually suspended.
            task = asyncio.eager_task_factory(loop, inspect_group(group))
            if not task.done():
                tasks.add(task)
                task.add_done_callback(tasks.discard)

    # Keep both queries and successive heights concurrent. join() waits for inspection.
    loop = asyncio.get_running_loop()
    tasks = set()
    try:
        while True:
            new_reports: dict = await new_reports_q.get()

            # Periodic cache statistics logging
            reports_processed += sum(len(reports) for reports in new_reports.values())
            if reports_processed >= cache_log_interval:
                cache_stats = await get_price_cache().get_stats()
                logger.debug(
                    f"💾 Price cache stats: {cache_stats['hits']} hits, {cache_stats['misses']} misses, "
                    f"{cache_stats['hit_rate']} hit rate, {cache_stats['size']} entries cached"
                )
                reports_processed = 0

            schedule_batch(new_reports)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def inspect_aggregate_report(
    agg_report: AggregateReport,
    config_watcher: ConfigWatcher,
    logger: logging,
    uri: str | None = None,
    power_thresholds: PowerThresholds | None = None,
) -> tuple[bool, str, dict[str, Any] | None] | None:
    """Inspect an aggregate report using the same logic as individual reports."""
    query_id = agg_report.query_id
    query_data = agg_report.query_data

    # Determine query type from query_data (same logic as inspect_reports)
    query = get_query(query_data)
    if query is None:
        logger.error(f"Unable to parse query data for aggregate report query id: {query_id}")
        return None

    # Get query type from the query object
    query_type = query.__class__.__name__
    logger.debug(f"CONFIG DEBUG: Aggregate report query type determined: {query_type}")

    # Check if query type is supported
    if not config_watcher.is_supported_query_type(query_type):
        logger.warning(f"CONFIG DEBUG: Aggregate report query type '{query_type}' is NOT supported")
        return None

    # Get configuration using the actual query type
    metrics = config_watcher.get_metrics_for_query(query_id, query_type)
    if metrics is None:
        logger.warning(f"No configuration available for aggregate report query {query_id[:16]}... of type {query_type}")
        return None

    # Get feed and trusted value (same logic as inspect_reports)
    # Uses cached fetch - aggregate reports often arrive shortly after new reports
    # for the same query_id, so we can reuse the cached value
    feed = await get_feed(query_id, query, logger)
    if feed is None:
        logger.error(f"Unable to get feed for aggregate report query id: {query_id}")
        return None

    # Pass the resolved query type so aggregate checks use the same TTL rules
    # as single-report inspection for that query.
    result = await fetch_value_cached(feed, query_id, logger, query_type=query_type)
    if result is None:
        logger.error(f"Unable to fetch trusted value for aggregate report query id: {query_id}")
        return None
    trusted_value, _ = result

    if metrics.metric.lower() == "percentage" and trusted_value == 0:
        query_info = extract_query_info(query, query_type=query_type)
        await send_zero_trusted_value_alert(query_id, query_type, query_info, logger)
        return None

    # Decode the aggregate hex value
    try:
        reported_value = decode_hex_value(agg_report.value)
    except (OverflowError, ValueError) as e:
        logger.error(f"🚨 Skipping aggregate report - invalid hex value: {e}")
        return None

    # Check if disputable using same logic
    alertable, disputable, diff = is_disputable(
        metrics.metric,
        metrics.alert_threshold,
        metrics.warning_threshold,
        reported_value,
        trusted_value,
        logger=logger,
    )

    if alertable is None:
        return None

    # Determine severity and action
    should_pause = False
    reason = ""
    power_info = None

    # Check if deviation exceeds pause threshold
    if diff >= metrics.pause_threshold:
        # Use power-based logic if Saga guard is enabled (both uri and power_thresholds provided)
        if uri and power_thresholds:
            reason = (
                f"Aggregate report deviation ({diff:.4f}) exceeds pause threshold "
                f"({metrics.pause_threshold:.4f}) - EVALUATING POWER THRESHOLDS"
            )

            power_info = await calculate_power_percentage(agg_report, uri, power_thresholds, logger)
            if power_info:
                should_pause = power_info["should_pause_immediately"]
                if power_info["should_pause_immediately"]:
                    immediate_threshold = power_thresholds.immediate_pause_threshold * 100
                    reason += (
                        f" | Power: {power_info['power_percentage']:.1f}% (>{immediate_threshold}%) - PAUSE IMMEDIATELY"
                    )
                elif power_info["should_pause_delayed"]:
                    delayed_threshold = power_thresholds.delayed_pause_threshold * 100
                    delay_hours = power_thresholds.pause_delay_hours
                    reason += (
                        f" | Power: {power_info['power_percentage']:.1f}% "
                        f"(>{delayed_threshold}%) - PAUSE AFTER {delay_hours}H DELAY"
                    )
                else:
                    should_pause = False
                    delayed_threshold = power_thresholds.delayed_pause_threshold * 100
                    reason += f" | Power: {power_info['power_percentage']:.1f}% (<{delayed_threshold}%) - NO PAUSE"
            else:
                # Fallback to immediate pause if power calculation fails
                should_pause = True
                reason += " | Power calculation failed - DEFAULTING TO IMMEDIATE PAUSE"
        else:
            # Traditional logic when Saga guard is not enabled or not properly configured
            should_pause = True
            reason = (
                f"Aggregate report deviation ({diff:.4f}) exceeds pause threshold "
                f"({metrics.pause_threshold:.4f}) - CIRCUIT BREAKER ACTIVATED"
            )

    elif disputable and metrics.warning_threshold > 0:
        # Use same category determination logic for non-pause alerts
        category = determine_dispute_category(
            category_thresholds={
                "major": metrics.major_threshold,
                "minor": metrics.minor_threshold,
                "warning": metrics.warning_threshold,
            },
            diff=diff,
        )
        reason = f"Aggregate report deviation ({diff:.4f}) exceeds {category} threshold"
    elif alertable:
        reason = f"Aggregate report deviation ({diff:.4f}) exceeds alert threshold"
    else:
        reason = f"acceptable deviation: {diff:.4f}"

    # Return appropriate format based on whether power thresholds were used
    if uri and power_thresholds:
        return should_pause, reason, power_info
    else:
        return should_pause, reason


async def calculate_power_percentage(
    agg_report: AggregateReport,
    uri: str,
    power_thresholds: PowerThresholds,
    logger: logging.Logger,
) -> dict[str, Any] | None:
    """Calculate the power percentage of an aggregate report relative to total non-jailed power.

    Args:
        agg_report: The aggregate report to analyze
        uri: RPC endpoint URI
        power_thresholds: Power threshold configuration
        logger: Logger instance

    Returns:
        Dict with power analysis results or None if query fails

    """
    try:
        # Query all reporters
        reporters_response = await query_reporters(uri, logger)
        if not reporters_response:
            logger.error("Failed to query reporters for power calculation")
            return None

        # Get aggregate power from the report
        aggregate_power = int(agg_report.aggregate_power)
        total_power = reporters_response.total_non_jailed_power

        if total_power == 0:
            logger.error("Total non-jailed power is 0 - cannot calculate percentage")
            return None

        # Calculate power percentage
        power_percentage = (aggregate_power / total_power) * 100.0

        # Determine pause decisions based on thresholds
        should_pause_immediately = power_percentage > (power_thresholds.immediate_pause_threshold * 100)
        should_pause_delayed = power_percentage > (power_thresholds.delayed_pause_threshold * 100)

        logger.info(
            f"Power analysis: aggregate={aggregate_power}, total={total_power}, "
            f"percentage={power_percentage:.2f}%, immediate_pause={should_pause_immediately}, "
            f"delayed_pause={should_pause_delayed}"
        )

        return {
            "aggregate_power": aggregate_power,
            "total_power": total_power,
            "power_percentage": power_percentage,
            "should_pause_immediately": should_pause_immediately,
            "should_pause_delayed": should_pause_delayed,
            "delay_hours": power_thresholds.pause_delay_hours,
            "immediate_threshold": power_thresholds.immediate_pause_threshold * 100,
            "delayed_threshold": power_thresholds.delayed_pause_threshold * 100,
        }

    except Exception as e:
        logger.error(f"Error calculating power percentage: {e}")
        return None


async def process_pending_pauses(
    pending_pauses: dict[str, PendingPause],
    saga_contract_manager: SagaContractManager | None,
    logger: logging.Logger,
    current_time: float,
) -> None:
    """Process pending pauses that have reached their delay timeout.

    Args:
        pending_pauses: Dictionary of pending pauses by query_id
        saga_contract_manager: Saga contract manager for pausing
        logger: Logger instance
        current_time: Current timestamp

    """
    expired_pauses = []

    for query_id, pending_pause in pending_pauses.items():
        delay_seconds = pending_pause.power_info["delay_hours"] * 3600
        if current_time >= pending_pause.trigger_time + delay_seconds:
            expired_pauses.append(query_id)

            logger.critical(
                f"🕐 DELAYED PAUSE TRIGGERED - {pending_pause.reason} - "
                f"Delay period ({pending_pause.power_info['delay_hours']}h) expired"
            )

            # Execute the pause
            if saga_contract_manager and pending_pause.contract_address != "0x0000000000000000000000000000000000000000":
                tx_hash, status = await saga_contract_manager.pause_contract(
                    pending_pause.contract_address, pending_pause.query_id
                )

                if tx_hash:
                    if status == "success":
                        logger.critical(f"🚨 DELAYED CONTRACT PAUSED SUCCESSFULLY - TxHash: {tx_hash}")
                    elif status == "timeout":
                        logger.warning(f"⏰ DELAYED PAUSE TRANSACTION PENDING - TxHash: {tx_hash}")
                else:
                    if status == "already_paused":
                        logger.warning(f"⚠️ CONTRACT ALREADY PAUSED - Address: {pending_pause.contract_address}")
                    else:
                        logger.error(
                            f"❌ DELAYED PAUSE FAILED - Address: {pending_pause.contract_address}, Status: {status}"
                        )
            else:
                logger.warning("⚠️ DELAYED PAUSE SKIPPED - Saga contract manager not available")

    # Remove expired pauses
    for query_id in expired_pauses:
        del pending_pauses[query_id]

    if expired_pauses:
        logger.info(f"Processed {len(expired_pauses)} expired pending pauses")


async def execute_contract_pause(
    saga_contract_manager: SagaContractManager | None,
    agg_report: AggregateReport,
    config_watcher: ConfigWatcher,
    logger: logging.Logger,
) -> None:
    """Execute contract pause for an aggregate report.

    Args:
        saga_contract_manager: Saga contract manager for pausing
        agg_report: The aggregate report triggering the pause
        config_watcher: Configuration watcher
        logger: Logger instance

    """
    if saga_contract_manager is not None:
        # Get contract address from config
        query_config = config_watcher.find_query_config(agg_report.query_id)

        if query_config and query_config.get("datafeed_ca"):
            contract_address = query_config.get("datafeed_ca")

            # Skip if placeholder address
            if contract_address != "0x0000000000000000000000000000000000000000":
                tx_hash, status = await saga_contract_manager.pause_contract(contract_address, agg_report.query_id)
                if tx_hash:
                    if status == "success":
                        logger.critical(f"🚨 CONTRACT PAUSED SUCCESSFULLY - TxHash: {tx_hash}")
                    elif status == "timeout":
                        logger.warning(f"⏰ PAUSE TRANSACTION PENDING - TxHash: {tx_hash}")
                else:
                    if status == "already_paused":
                        logger.warning(f"⚠️ CONTRACT ALREADY PAUSED - Address: {contract_address}")
                    elif status == "not_guardian":
                        logger.error(f"❌ NOT AUTHORIZED - Account is not a guardian for contract {contract_address}")
                    elif status == "no_contract":
                        logger.error(f"❌ NO CONTRACT FOUND - Address: {contract_address}")
                    elif status == "invalid_address":
                        logger.error(f"❌ INVALID ADDRESS - Address: {contract_address}")
                    else:
                        logger.error(f"❌ FAILED TO PAUSE CONTRACT - Address: {contract_address}, Status: {status}")
            else:
                logger.warning(
                    f"⚠️ PAUSE SKIPPED - No valid contract address configured for query {agg_report.query_id[:16]}..."
                )
        else:
            logger.warning(f"⚠️ PAUSE SKIPPED - No contract address found in config for query {agg_report.query_id[:16]}...")
    else:
        logger.warning(
            "⚠️ PAUSE SKIPPED - Saga contract manager not initialized (check SAGA_EVM_RPC_URL and SAGA_PRIVATE_KEY)"
        )


async def agg_reports_queue_handler(
    agg_reports_q: asyncio.Queue,
    config_watcher: ConfigWatcher,
    logger: logging,
    saga_contract_manager: SagaContractManager | None = None,
    uri: str | None = None,
    power_thresholds: PowerThresholds | None = None,
) -> None:
    """Handle aggregate reports from the queue and check for pause conditions."""
    processed_reports = {}  # Track processed reports with timestamps to detect duplicates
    pending_pauses = {}  # Track pending pauses for delayed power thresholds {query_id: PendingPause}
    last_cleanup_time = time.time()
    last_pending_check = time.time()
    cleanup_interval = 24 * 60 * 60  # 24 hours in seconds
    pending_check_interval = 60  # Check pending pauses every minute

    while True:
        # Check for pending pauses that have reached their delay timeout
        current_time = time.time()
        if current_time - last_pending_check >= pending_check_interval:
            await process_pending_pauses(pending_pauses, saga_contract_manager, logger, current_time)
            last_pending_check = current_time

        agg_report: AggregateReport = await agg_reports_q.get()

        # Create a unique key for this report to detect duplicates (keep for safety)
        report_key = f"{agg_report.query_id}:{agg_report.height}:{agg_report.value}:{agg_report.micro_report_height}"
        current_time = time.time()

        # Periodic cleanup of old processed reports to prevent memory growth
        if current_time - last_cleanup_time >= cleanup_interval:
            initial_count = len(processed_reports)
            cutoff_time = current_time - cleanup_interval  # Remove entries older than 24 hours
            processed_reports = {k: v for k, v in processed_reports.items() if v >= cutoff_time}
            cleaned_count = initial_count - len(processed_reports)
            logger.info(f"🧹 Cleaned up {cleaned_count} old processed report entries (kept {len(processed_reports)})")
            last_cleanup_time = current_time

        if report_key in processed_reports:
            time_diff = current_time - processed_reports[report_key]
            logger.warning(f"🚨 DUPLICATE DETECTED! Report already processed {time_diff:.3f}s ago: {report_key}")
            # Skip processing duplicate
            agg_reports_q.task_done()
            continue
        else:
            processed_reports[report_key] = current_time

        # Log the aggregate report with decoded value for readability
        try:
            decoded_value = decode_hex_value(agg_report.value)
            logger.info(
                f"Aggregate Report found - qId: {agg_report.query_id[:16]}... value: {decoded_value:.6f} "
                f"power: {agg_report.aggregate_power} height: {agg_report.height}"
            )
        except (OverflowError, ValueError) as e:
            logger.error(f"🚨 Skipping aggregate report - invalid hex value: {e}")
            logger.info(
                f"Aggregate Report found - qId: {agg_report.query_id[:16]}... value: DECODE_ERROR "
                f"power: {agg_report.aggregate_power} height: {agg_report.height}"
            )
            agg_reports_q.task_done()
            continue

        # Inspect aggregate report using same logic as individual reports
        inspection_result = await inspect_aggregate_report(agg_report, config_watcher, logger, uri, power_thresholds)

        if inspection_result:
            # Handle both 2-tuple and 3-tuple return formats for backward compatibility
            if len(inspection_result) == 3:
                should_pause, reason, power_info = inspection_result
            else:
                should_pause, reason = inspection_result
                power_info = None

            # Check if this report should trigger immediate pause or delayed pause
            immediate_pause = should_pause
            delayed_pause = False

            if power_info and not should_pause:
                # Check if this meets delayed pause criteria
                delayed_pause = power_info.get("should_pause_delayed", False)

            if immediate_pause:
                logger.critical(f"🚨 CIRCUIT BREAKER ACTIVATED: {reason}")

                # Remove any existing pending pause for this query (superseded by immediate pause)
                if agg_report.query_id in pending_pauses:
                    del pending_pauses[agg_report.query_id]
                    logger.info(f"Removed pending pause for {agg_report.query_id[:16]}... (superseded by immediate pause)")

                # Execute immediate pause
                await execute_contract_pause(saga_contract_manager, agg_report, config_watcher, logger)

            elif delayed_pause:
                logger.critical(f"🕐 DELAYED PAUSE SCHEDULED: {reason}")

                # Get contract address for delayed pause
                query_config = config_watcher.find_query_config(agg_report.query_id)

                if query_config and query_config.get("datafeed_ca"):
                    contract_address = query_config.get("datafeed_ca")

                    if contract_address != "0x0000000000000000000000000000000000000000":
                        # Check if there's already a pending pause for this query
                        if agg_report.query_id in pending_pauses:
                            logger.info(f"Pending pause already exists for {agg_report.query_id[:16]}...")
                        else:
                            # Create pending pause
                            pending_pause = PendingPause(
                                query_id=agg_report.query_id,
                                contract_address=contract_address,
                                trigger_time=current_time,
                                power_info=power_info,
                                agg_report=agg_report,
                                reason=reason,
                            )
                            pending_pauses[agg_report.query_id] = pending_pause

                            logger.critical(
                                f"⏰ PAUSE SCHEDULED - Will pause {contract_address} "
                                f"for query {agg_report.query_id[:16]}... "
                                f"in {power_info['delay_hours']} hours if not disputed"
                            )
                    else:
                        logger.warning(
                            f"⚠️ DELAYED PAUSE SKIPPED - No valid contract address for query {agg_report.query_id[:16]}..."
                        )
                else:
                    logger.warning(f"⚠️ DELAYED PAUSE SKIPPED - No contract config for query {agg_report.query_id[:16]}...")
            else:
                # Report validated - no action needed
                pass
        else:
            logger.warning("Could not validate aggregate report - configuration or trusted source unavailable")

        agg_reports_q.task_done()


async def send_staleness_alert(
    query_id: str,
    query_type: str,
    asset_pair: str,
    cache_result: CacheResult,
    logger: logging.Logger,
) -> None:
    """Send Discord alert when cache is stale (too old to be trusted).

    Args:
        query_id: The query ID
        query_type: The query type string
        asset_pair: Asset pair string (e.g. "eth/usd" or "Unknown")
        cache_result: CacheResult with staleness information
        logger: Logger instance

    """
    try:
        from datetime import datetime

        fetch_time_str = datetime.fromtimestamp(cache_result.fetch_time).strftime("%Y-%m-%d %H:%M:%S")

        alert_msg = f"**QueryId:** {query_id}\n"
        alert_msg += f"**QueryType:** {query_type}\n"
        if asset_pair != "Unknown":
            alert_msg += f"**Asset pair:** {asset_pair}\n"
        alert_msg += f"**Cached Value:** {cache_result.value}\n"
        alert_msg += f"**Cache Age:** {cache_result.age_seconds:.1f} seconds\n"
        alert_msg += f"**Last Fetched:** {fetch_time_str}\n"
        alert_msg += "**Status:** Cache is stale - check telliot sources for errors"

        logger.warning(f"Staleness alert:\n{alert_msg}")
        generic_alert(alert_msg, description="⏰ **STALE CACHE WARNING**")

    except Exception as e:
        logger.error(f"Failed to send staleness alert: {e}")


async def send_cache_recovery_alert(
    query_id: str,
    query_type: str,
    asset_pair: str,
    logger: logging.Logger,
) -> None:
    """Send Discord alert when a previously stale cache has recovered.

    Fires once after the cache has been fresh for at least 5 minutes AND
    the stale episode lasted at least 10 minutes total.
    """
    try:
        alert_msg = f"**QueryId:** {query_id}\n"
        alert_msg += f"**QueryType:** {query_type}\n"
        if asset_pair != "Unknown":
            alert_msg += f"**Asset pair:** {asset_pair}\n"
        alert_msg += "**Status:** Telliot feed is returning fresh values again"

        logger.info(f"Cache recovery alert:\n{alert_msg}")
        generic_alert(alert_msg, description="✅ **CACHE FRESHNESS RECOVERED**")

    except Exception as e:
        logger.error(f"Failed to send cache recovery alert: {e}")


async def send_zero_trusted_value_alert(
    query_id: str,
    query_type: str,
    query_info: str,
    logger: logging.Logger,
    reported_value: Any | None = None,
) -> None:
    """Send Discord alert when a percentage-based trusted value is zero.

    A zero trusted value makes percentage comparisons invalid, so we alert and
    skip inspection instead of treating the report as disputable.
    """
    try:
        query_label = query_info if isinstance(query_info, str) and query_info else query_type

        alert_msg = f"**QueryId:** {query_id}\n"
        alert_msg += f"**QueryType:** {query_type}\n"
        if query_label and query_label not in {query_type, "Unknown"}:
            alert_msg += f"**Asset:** {query_label}\n"
        if reported_value is not None:
            alert_msg += f"**Reported Value:** {reported_value}\n"
        alert_msg += f"**Status:** Trusted value for {query_label} query was 0"

        logger.warning(f"Zero trusted value alert:\n{alert_msg}")
        generic_alert(alert_msg, description="⚠️ **TRUSTED VALUE WAS 0**")
    except Exception as e:
        logger.error(f"Failed to send zero trusted value alert: {e}")


async def send_condition_resolved_alert(
    query_id: str,
    query_type: str,
    query_info: str,
    active_state: dict,
    logger: logging.Logger,
) -> None:
    """Send Discord alert when a previously alertable condition has resolved.

    Called once when a query_id that was in an active alert state returns to
    a value within acceptable thresholds.
    """
    try:
        from datetime import datetime

        first_seen_str = datetime.fromtimestamp(active_state["first_seen"]).strftime("%Y-%m-%d %H:%M:%S")
        suppressed = active_state["suppressed_count"]

        alert_msg = f"**QueryId:** {query_id}\n"
        alert_msg += f"**QueryType:** {query_type}\n"
        if query_info and query_info not in {query_type, "Unknown"}:
            alert_msg += f"**Asset:** {query_info}\n"
        alert_msg += f"**Alert first triggered:** {first_seen_str}\n"
        if suppressed > 0:
            alert_msg += f"**Suppressed repeat alerts:** {suppressed}\n"
        alert_msg += "**Status:** Reported values are back within acceptable thresholds"

        logger.info(f"Condition resolved alert:\n{alert_msg}")
        generic_alert(alert_msg, description="✅ **ALERT CONDITION RESOLVED**")

    except Exception as e:
        logger.error(f"Failed to send condition resolved alert: {e}")


async def send_unsupported_query_alert(
    query_id: str,
    query_type: str,
    asset_pair: str,
    report: NewReport,
    logger: logging.Logger,
    description: str,
    try_decode: bool = False,
) -> None:
    """Send Discord alert for unsupported queries (foreign or unknown type).

    Args:
        query_id: The query ID
        query_type: The query type string
        asset_pair: Asset pair string (e.g. "eth/usd" or "Unknown")
        report: The NewReport object
        logger: Logger instance
        description: Alert description (e.g. "⚠️ **QUERY NOT FOUND IN TELLIOT OR CONFIGS**")
        try_decode: If True, attempt to decode value; if False, use raw hex

    """
    try:
        # Extract reported value for display
        if try_decode:
            try:
                query_obj = get_query(report.query_data)
                if query_obj:
                    reported_value = query_obj.value_type.decode(bytes.fromhex(report.value))
                else:
                    reported_value = report.value
            except Exception:
                reported_value = report.value
        else:
            reported_value = report.value

        # Build the alert message
        alert_msg = f"**QueryId:** {query_id}\n"
        alert_msg += f"**QueryType:** {query_type}\n"
        if asset_pair != "Unknown":
            alert_msg += f"**Asset pair:** {asset_pair}\n"
        alert_msg += f"**Value:** {reported_value}\n"
        alert_msg += f"**Reporter:** {report.reporter}\n"
        alert_msg += f"**Tx Hash:** {report.tx_hash}"

        logger.info(f"Unsupported query alert:\n{alert_msg}")
        generic_alert(alert_msg, description=description)

    except Exception as e:
        logger.error(f"Failed to send unsupported query alert: {e}")


def _alert_undecodable_bridge_report(r: NewReport, query_id: str, what: str, logger: logging.Logger) -> None:
    """Tell the operator a bridge report could not be decoded, so it cannot be verified at all.

    An alert failure is logged and swallowed: it must not stop the remaining reports in the loop.
    """
    try:
        bridge_ledger_alert(
            "🌉 **BRIDGE REPORT UNDECODABLE: NOT VERIFIED**",
            {
                "Tx Hash": r.tx_hash,
                "Reporter": r.reporter,
                "QueryId": query_id,
                "Meta ID": r.meta_id,
                "Detail": f"could not decode the {what}; this report is NOT being verified",
            },
        )
    except Exception as e:
        logger.error(f"Bridge undecodable-report alert failed for {r.tx_hash}: {e}")


async def inspect_trbbridge_reports(
    reports: list[NewReport],
    disputes_q: asyncio.Queue,
    query_id: str,
    metrics: Metrics,
    logger: logging,
    contract_address_env: str = "TRBBRIDGE_CONTRACT_ADDRESS",
    height_tracker: HeightTracker | None = None,
) -> bool:
    """Inspect reports for TRBBridge/TRBBridgeV2 query type and check if they are disputable.

    For TRBBridge reports, we decode the deposit ID from queryData, fetch the deposit details
    from the contract's deposits mapping, and compare against the reported values.

    reports: list of new_reports for a query id
    disputes_q: the queue to add disputes to for dispute processing
    query_id: the hash of the query data used to fetch the value.
    metrics: the metrics object for the query id
    logger: the logger object
    contract_address_env: env var name for the bridge contract address
    """
    # Env override first, then built-in defaults keyed by the Layer chain (bridge_networks).
    raw_contract = resolve_contract_address(contract_address_env, logger=logger)
    chain_id = resolve_bridge_chain_id(logger=logger)

    if not raw_contract:
        logger.error(
            f"{contract_address_env} not set (and no built-in default for Layer chain '{os.getenv('CHAIN_ID', '')}')"
        )
        return False

    # Store the checksummed form so later contract reads use one canonical address.
    try:
        contract_address = Web3.to_checksum_address(raw_contract)
    except ValueError:
        logger.error(f"{contract_address_env} is not a valid ETH address: {raw_contract}")
        return False

    logger.info(f"TRBBridge contract address: {contract_address}")
    logger.info(f"chain ID: {chain_id}")

    ledger = get_bridge_ledger()
    provider_builder = make_provider_builder(chain_id, logger=logger)

    async def inspect_deposit(r: NewReport) -> None:
        # Decode the reported value
        reported_details = decode_report_value(r.value)
        if reported_details is None:
            logger.error(f"Failed to decode reported value for TRBBridge query {query_id}")
            _alert_undecodable_bridge_report(r, query_id, "reported value", logger)
            return

        reported_eth_addr, reported_layer_addr, reported_amount, reported_tip = reported_details

        # Deposit ID drives both the eth read and the persistent ledger row
        deposit_id = decode_query_data(r.query_data)
        if deposit_id is None:
            logger.error(f"Failed to decode deposit ID for TRBBridge query {query_id}")
            _alert_undecodable_bridge_report(r, query_id, "query data", logger)
            return

        reported_value = {
            "eth_address": reported_eth_addr,
            "layer_address": reported_layer_addr,
            "amount": reported_amount,
            "tip": reported_tip,
        }
        report_ts = (int(r.timestamp) / 1000.0) if r.timestamp else time.time()

        # A catch-up replay of a finished row must not re-inspect or dispute.
        existing = ledger.find(r.tx_hash, query_id, r.reporter, reported_value)
        if existing is not None and existing["status"] in (STATUS_GOOD, STATUS_BAD):
            return

        # Tier 1 does not wait on the confirm read. A match is good; a zero struct or a
        # mismatch is pending and the reconciler confirms it on the next cycle.
        verdict, trusted = await get_bridge_verdict(
            provider_builder, contract_address, deposit_id, reported_value, confirm=False, logger=logger
        )

        if verdict == "unavailable":
            # A failed eth read becomes a persisted `unverified` row + alert, never a silent
            # skip indistinguishable from a verified-good report. The reconciler retries forever.
            newly_recorded = ledger.upsert_report(
                tx_hash=r.tx_hash,
                query_id=query_id,
                query_type=r.query_type,
                contract_address=contract_address,
                deposit_id=deposit_id,
                reported_value=reported_value,
                status=STATUS_UNVERIFIED,
                report_ts=report_ts,
                reporter=r.reporter,
                power=r.power,
                meta_id=r.meta_id,
                last_error="rpc_error",
            )
            if newly_recorded:  # catch-up replays must not re-alert
                bridge_ledger_alert(
                    "🌉 NO FUNCTIONAL RPC AVAILABLE TO CHECK BRIDGE REPORT!",
                    {
                        "QueryId": query_id,
                        "QueryType": r.query_type,
                        "Deposit ID": deposit_id,
                        "Reporter": r.reporter,
                        "Tx Hash": r.tx_hash,
                        "Reason": "all RPC providers failed; reconciler will retry until a verdict",
                    },
                )
            return

        if verdict == "pending":
            # Due on the next reconciler cycle, which runs the 60s confirm. No dispute
            # and no Discord alert on this path — the new-report queue is not held.
            interval = get_reconcile_interval()
            ledger.upsert_report(
                tx_hash=r.tx_hash,
                query_id=query_id,
                query_type=r.query_type,
                contract_address=contract_address,
                deposit_id=deposit_id,
                reported_value=reported_value,
                status=STATUS_UNVERIFIED,
                report_ts=report_ts,
                reporter=r.reporter,
                power=r.power,
                meta_id=r.meta_id,
                last_error="waiting for the confirm read",
                state_ts=time.time() - interval,
            )
            return

        status = STATUS_GOOD if verdict == "ok" else STATUS_BAD
        last_error = None if verdict == "ok" else "tier1_confirmed_bad"
        if existing is not None and existing["status"] == STATUS_UNVERIFIED:
            ledger.set_status(existing["id"], status, error=last_error)
        else:
            ledger.upsert_report(
                tx_hash=r.tx_hash,
                query_id=query_id,
                query_type=r.query_type,
                contract_address=contract_address,
                deposit_id=deposit_id,
                reported_value=reported_value,
                status=status,
                report_ts=report_ts,
                reporter=r.reporter,
                power=r.power,
                meta_id=r.meta_id,
                last_error=last_error,
            )

        trusted_value = trusted

        logger.info(f"TRBBridge Reported: {reported_value}")
        logger.info(f"TRBBridge Trusted: {trusted_value}")
        logger.info(f"TRBBridge verdict: {verdict}")

        # Dispute only when this pass is the one that records bad (first sight, or the
        # transition out of unverified). A later replay hits the good/bad skip above.
        await inspect(
            r,
            reported_value,
            trusted_value,
            disputes_q,
            metrics,
            logger,
            query=None,
        )

    for r in reports:
        await inspect_deposit(r)
        if height_tracker:
            height_tracker.inspected([r.event_key])

    return True


async def perform_dispute_verification(
    disputable: bool,
    diff: float,
    reported_value: Any,
    metrics: Metrics,
    logger: logging.Logger,
    trusted_value_fetcher: Any = None,
    zero_trusted_value_handler: Callable[[], Awaitable[None]] | None = None,
) -> dict[str, Any]:
    """Perform verification logic to determine if a dispute should be submitted.

    Flow for SpotPrice/EVMCall (with fetcher):
    1. If cached check crosses threshold → immediately fetch fresh trusted value
    2. If fresh value still crosses threshold → wait 10s → fetch again → dispute if still bad

    Flow for TRBBridge (without fetcher):
    - Single check, immediate dispute if threshold crossed

    Returns:
        Dict with keys: should_dispute, dispute_category, immediate_refresh_value,
        immediate_refresh_time, immediate_check_disputable, immediate_diff,
        final_trusted_value, final_trusted_time, final_check_disputable, final_diff

    """
    result = {
        "should_dispute": False,
        "dispute_category": None,
        # Immediate refresh (right after cached check fails)
        "immediate_refresh_value": None,
        "immediate_refresh_time": None,
        "immediate_check_disputable": None,
        "immediate_diff": None,
        # Final check (after 10s delay)
        "final_trusted_value": None,
        "final_trusted_time": None,
        "final_check_disputable": None,
        "final_diff": None,
        # Legacy aliases for backward compatibility with alert formatting
        "second_trusted_value": None,
        "second_trusted_time": None,
        "second_check_disputable": None,
        "second_diff": None,
        "zero_trusted_value_detected": False,
        "verification_failed": False,
        "verification_failure_reason": None,
    }

    if disputable and trusted_value_fetcher is not None:
        # Step 1: Immediately fetch fresh trusted value (cached check crossed threshold)
        logger.info(f"🔄 Cached check crossed threshold (diff: {diff}). Immediately fetching fresh trusted value...")

        try:
            immediate_result = await trusted_value_fetcher()
            if immediate_result is None:
                logger.error("❌ Failed to fetch fresh trusted value. Cancelling dispute.")
                result["verification_failed"] = True
                result["verification_failure_reason"] = "Fresh trusted value verification failed on immediate refresh."
                return result

            # Extract value from result tuple
            result["immediate_refresh_value"] = (
                immediate_result[0] if isinstance(immediate_result, tuple) else immediate_result
            )
            result["immediate_refresh_time"] = time.time()
            logger.info(f"✅ Fresh trusted value fetched: {result['immediate_refresh_value']}")

            if metrics.metric.lower() == "percentage" and result["immediate_refresh_value"] == 0:
                result["zero_trusted_value_detected"] = True
                if zero_trusted_value_handler is not None:
                    await zero_trusted_value_handler()
                logger.warning("Fresh trusted value was 0. Cancelling dispute.")
                return result

            # Step 2: Check if fresh value still crosses threshold
            _, immediate_disputable, immediate_diff = is_disputable(
                metrics.metric,
                metrics.alert_threshold,
                metrics.warning_threshold,
                reported_value,
                result["immediate_refresh_value"],
                logger=logger,
            )
            result["immediate_check_disputable"] = immediate_disputable
            result["immediate_diff"] = immediate_diff

            if not immediate_disputable:
                # Reuse the existing "second check" alert fields so operators can see
                # the refreshed trusted value that cleared the dispute.
                result["second_trusted_value"] = result["immediate_refresh_value"]
                result["second_trusted_time"] = result["immediate_refresh_time"]
                result["second_check_disputable"] = immediate_disputable
                result["second_diff"] = immediate_diff
                logger.info(
                    f"⚠️ Fresh check did NOT cross threshold (diff: {immediate_diff})."
                    " Dispute cancelled - likely stale cache."
                )
                return result

            logger.info(
                f"✅ Fresh check still crosses threshold (diff: {immediate_diff})."
                " Waiting 10 seconds for final verification..."
            )

            # Step 3: Wait 10 seconds then fetch again
            await asyncio.sleep(10)

            logger.info("📡 Fetching final trusted value for verification...")
            final_result = await trusted_value_fetcher()

            if final_result is None:
                logger.error("❌ Failed to fetch final trusted value. Cancelling dispute.")
                result["verification_failed"] = True
                result["verification_failure_reason"] = "Fresh trusted value verification failed during final check."
                return result

            # Extract value from result tuple
            result["final_trusted_value"] = final_result[0] if isinstance(final_result, tuple) else final_result
            result["final_trusted_time"] = time.time()
            # Set legacy aliases for alert formatting
            result["second_trusted_value"] = result["final_trusted_value"]
            result["second_trusted_time"] = result["final_trusted_time"]
            logger.info(f"✅ Final trusted value fetched: {result['final_trusted_value']}")

            if metrics.metric.lower() == "percentage" and result["final_trusted_value"] == 0:
                result["zero_trusted_value_detected"] = True
                if zero_trusted_value_handler is not None:
                    await zero_trusted_value_handler()
                logger.warning("Final trusted value was 0. Cancelling dispute.")
                return result

            # Step 4: Final check - only dispute if still crosses threshold
            _, final_disputable, final_diff = is_disputable(
                metrics.metric,
                metrics.alert_threshold,
                metrics.warning_threshold,
                reported_value,
                result["final_trusted_value"],
                logger=logger,
            )
            result["final_check_disputable"] = final_disputable
            result["final_diff"] = final_diff
            # Set legacy aliases
            result["second_check_disputable"] = final_disputable
            result["second_diff"] = final_diff

            if final_disputable:
                logger.info(f"✅ Final check still crosses threshold (diff: {final_diff}). Proceeding with dispute.")
                result["should_dispute"] = True

                # Determine dispute category
                if metrics.metric.lower() == "equality":
                    result["dispute_category"] = equality_dispute_category(metrics)
                else:
                    category = determine_dispute_category(
                        diff=final_diff,
                        category_thresholds={
                            "major": metrics.major_threshold,
                            "minor": metrics.minor_threshold,
                            "warning": metrics.warning_threshold,
                        },
                    )
                    if category is not None:
                        result["dispute_category"] = category
            else:
                logger.info(f"⚠️ Final check did NOT cross threshold (diff: {final_diff}). Dispute cancelled.")

        except Exception as e:
            logger.error(f"❌ Error during dispute verification: {e}. Cancelling dispute.")
            result["verification_failed"] = True
            result["verification_failure_reason"] = f"Fresh trusted value verification failed: {e}"

    elif disputable and trusted_value_fetcher is None:
        # Single-check logic for TRBBridge queries (no fetcher available)
        logger.info(f"disputable: true, diff: {diff} (single-check mode)")

        # For equality metrics, the dispute level is whichever threshold is set to 1.0
        if metrics.metric.lower() == "equality":
            category = equality_dispute_category(metrics)
            if category is not None:
                result["dispute_category"] = category
                result["should_dispute"] = True
                logger.info(f"Auto-disputing equality mismatch at {category} level")
            else:
                logger.debug("No dispute level configured for equality metric (no threshold set to 1.0)")
        else:
            # For other metrics, use traditional threshold-based logic
            category = determine_dispute_category(
                diff=diff,
                category_thresholds={
                    "major": metrics.major_threshold,
                    "minor": metrics.minor_threshold,
                    "warning": metrics.warning_threshold,
                },
            )
            if category is not None:
                result["dispute_category"] = category
                result["should_dispute"] = True

    return result


async def inspect(
    report: NewReport,
    reported_value: Any,
    trusted_value: Any,
    disputes_q: asyncio.Queue,
    metrics: Metrics,
    logger: logging,
    query: Any = None,
    trusted_value_fetcher: Any = None,
) -> None:
    """Inspect a new report and check if it is disputable.

    Args:
        report: The report to inspect
        reported_value: The decoded reported value
        trusted_value: The trusted value to compare against
        disputes_q: Queue for sending disputes
        metrics: Threshold metrics configuration
        logger: Logger instance
        query: Optional query object from telliot-feeds
        trusted_value_fetcher: Optional async callable that returns (value, timestamp) tuple for re-fetching trusted value

    """
    # Per-report logging removed - now using batch summaries at height changes

    display = {
        "REPORTER": report.reporter,
        "QUERY_TYPE": report.query_type,
        "QUERY_ID": report.query_id,
        "AGGREGATE_METHOD": report.aggregate_method,
        "CYCLELIST": report.cyclelist,
        "POWER": report.power,
        "TIMESTAMP": int(report.timestamp),
        "TRUSTED_VALUE": trusted_value,
        "TX_HASH": report.tx_hash,
    }
    display["CURRENT_TIME"] = int(time.time() * 1000)
    display["TIME_DIFF"] = display["CURRENT_TIME"] - (int(report.timestamp))
    display["VALUE"] = reported_value

    # Store first trusted value timestamp
    first_trusted_value = trusted_value
    first_trusted_time = time.time()
    query_info = extract_query_info(query, query_type=report.query_type)

    async def alert_zero_trusted_value() -> None:
        await send_zero_trusted_value_alert(
            report.query_id,
            report.query_type,
            query_info,
            logger,
            reported_value=reported_value,
        )

    if metrics.metric.lower() == "percentage" and trusted_value == 0:
        await alert_zero_trusted_value()
        display["DISPUTABLE"] = False
        add_to_table(display)
        return None

    # compare values and check against threshold- three metrics(percentage, equality, range)
    alertable, disputable, diff = is_disputable(
        metrics.metric,
        metrics.alert_threshold,
        metrics.warning_threshold,
        reported_value,
        trusted_value,
        logger=logger,
    )
    if alertable is None:
        return None

    # Alert condition state tracking: detect new conditions and resolutions
    alert_tracker = get_alert_state_tracker()

    if not alertable:
        # Value is within acceptable threshold - check if we had an active alert condition
        if alert_tracker.check_resolved(report.query_id):
            active_state = alert_tracker.get_active_state(report.query_id)
            await send_condition_resolved_alert(report.query_id, report.query_type, query_info, active_state, logger)
            alert_tracker.mark_resolved(report.query_id)
        display["DISPUTABLE"] = disputable
        add_to_table(display)
        return None

    # Determine dispute level for Discord alert
    dispute_level = None
    is_disputable_flag = disputable  # Use the disputable value directly

    if disputable:
        if metrics.metric.lower() == "equality":
            dispute_level = equality_dispute_category(metrics)
        else:
            category = determine_dispute_category(
                diff=diff,
                category_thresholds={
                    "major": metrics.major_threshold,
                    "minor": metrics.minor_threshold,
                    "warning": metrics.warning_threshold,
                },
            )
            if category:
                dispute_level = category

    # Perform dispute verification (double-check for SpotPrice, single-check for others)
    verification_result = await perform_dispute_verification(
        disputable,
        diff,
        reported_value,
        metrics,
        logger,
        trusted_value_fetcher,
        zero_trusted_value_handler=alert_zero_trusted_value,
    )

    should_dispute = verification_result["should_dispute"]
    dispute_category = verification_result["dispute_category"]
    second_trusted_value = verification_result["second_trusted_value"]
    second_trusted_time = verification_result["second_trusted_time"]
    second_check_disputable = verification_result["second_check_disputable"]
    second_diff = verification_result["second_diff"]
    zero_trusted_value_detected = verification_result["zero_trusted_value_detected"]
    verification_failed = verification_result["verification_failed"]
    verification_failure_reason = verification_result["verification_failure_reason"]

    if zero_trusted_value_detected:
        display["DISPUTABLE"] = False
        add_to_table(display)
        return None

    # Send Discord alert AFTER double-check completes (or immediately if no double-check)
    if alertable or (disputable and trusted_value_fetcher is not None):
        import os
        from datetime import datetime

        from layer_values_monitor.discord import build_alert_message, format_difference, format_values
        from layer_values_monitor.dispute import get_disputer_address, validate_keyring_config

        diff_str = format_difference(diff, metrics.metric)

        # Build message based on whether we did double-check
        if second_trusted_value is not None:
            # Double-check was performed - custom message format
            first_time_str = datetime.fromtimestamp(first_trusted_time).strftime("%Y-%m-%d %H:%M:%S")
            second_time_str = datetime.fromtimestamp(second_trusted_time).strftime("%Y-%m-%d %H:%M:%S")

            # Determine description based on dispute status
            if should_dispute:
                description = "🚨 **ATTEMPTING TO SEND DISPUTE**"
            else:
                description = "⚠️ **SECOND INSPECTION TRIGGERED, BUT NO DISPUTE SENT**"

            # Build custom message (without description - it's passed separately)
            msg = f"**QueryId:** {report.query_id}\n"
            msg += f"**Asset:** {query_info}\n"
            if report.query_type:
                msg += f"**QueryType:** {report.query_type}\n"
            if dispute_level:
                msg += f"**Level:** {dispute_level}\n"
            msg += f"**Reported Value:** {reported_value}\n"
            msg += f"**First Trusted Value:** {first_trusted_value} (retrieved at {first_time_str})\n"
            msg += f"**Second Trusted Value:** {second_trusted_value} (retrieved at {second_time_str})\n"
            msg += f"**First Check Difference:** {diff_str}\n"
            if second_check_disputable is not None:
                second_diff_str = format_difference(second_diff, metrics.metric)
                msg += f"**Second Check Difference:** {second_diff_str}\n"
            msg += f"**Reporter:** {report.reporter}\n"
            msg += f"**Power:** {report.power}\n"
            msg += f"**Tx Hash:** {report.tx_hash}\n"

            # Add disputer info if disputing
            if should_dispute and dispute_level != "warning":
                binary_path = os.getenv("LAYER_BINARY_PATH")
                key_name = os.getenv("LAYER_KEY_NAME")
                kb = os.getenv("LAYER_KEYRING_BACKEND")
                kdir = os.getenv("LAYER_KEYRING_DIR")

                if binary_path and key_name and kb and kdir:
                    if validate_keyring_config(binary_path, key_name, kb, kdir):
                        disputer_address = get_disputer_address(binary_path, key_name, kb, kdir)
                        if disputer_address:
                            msg += f"**Disputer:** {disputer_address}, {key_name}\n"
                    else:
                        msg += f"**Disputer:** {key_name} improperly configured, no dispute sent\n"

            logger.info(f"Double-check alert:\n{description}\n{msg}")
            if alert_tracker.should_alert(report.query_id):
                alert_tracker.mark_active(report.query_id, diff, query_info)
                generic_alert(msg, description=description)
            else:
                alert_tracker.record_suppressed(report.query_id, diff)
                state = alert_tracker.get_active_state(report.query_id)
                suppressed = state["suppressed_count"] if state else "?"
                logger.info(
                    f"Alert suppressed for {report.query_id[:16]}... - condition already active "
                    f"(suppressed {suppressed} time(s) since {description})"
                )

        else:
            # Standard single-check alert (no fetcher or not disputable)
            value_display = format_values(reported_value, trusted_value, query_type=report.query_type)

            # Get disputer information based on dispute level and keyring config
            disputer_info = None
            if is_disputable_flag and dispute_level != "warning" and not verification_failed:
                # Only show disputer info for disputable alerts (not warnings)
                binary_path = os.getenv("LAYER_BINARY_PATH")
                key_name = os.getenv("LAYER_KEY_NAME")
                kb = os.getenv("LAYER_KEYRING_BACKEND")
                kdir = os.getenv("LAYER_KEYRING_DIR")

                if binary_path and key_name and kb and kdir:
                    # Check if keyring is properly configured
                    if validate_keyring_config(binary_path, key_name, kb, kdir):
                        disputer_address = get_disputer_address(binary_path, key_name, kb, kdir)
                        if disputer_address:
                            disputer_info = f"{disputer_address}, {key_name}"
                    else:
                        disputer_info = f"{key_name} improperly configured, no dispute sent"

            msg = build_alert_message(
                query_info=query_info,
                value_display=value_display,
                diff_str=diff_str,
                reporter=report.reporter,
                power=report.power,
                tx_hash=report.tx_hash,
                query_type=report.query_type,
                disputer_info=disputer_info,
                level=dispute_level,
            )

            # Determine description based on whether it's disputable
            if verification_failed:
                description = "⚠️ **VERIFICATION FAILED - NO DISPUTE SENT**"
                reason = verification_failure_reason or "Fresh trusted value verification failed."
                msg += f"\n**Status:** {reason}"
            elif alertable and not is_disputable_flag:
                description = "⚠️ **ALERT THRESHOLD TRIGGERED, BUT NOT AT DISPUTE LEVEL**"
            else:
                description = "❗**FOUND SOMETHING**❗"

            logger.info(f"Alertable value detected:\n{msg}")
            if alert_tracker.should_alert(report.query_id):
                alert_tracker.mark_active(report.query_id, diff, query_info)
                generic_alert(msg, description=description)
            else:
                alert_tracker.record_suppressed(report.query_id, diff)
                state = alert_tracker.get_active_state(report.query_id)
                suppressed = state["suppressed_count"] if state else "?"
                logger.info(
                    f"Alert suppressed for {report.query_id[:16]}... - condition already active "
                    f"(suppressed {suppressed} time(s))"
                )

    display["DISPUTABLE"] = disputable

    # Submit dispute if needed
    if should_dispute and dispute_category is not None:
        logger.info(f"Getting ready to send dispute tx... reported value: {reported_value}")
        fee = determine_dispute_fee(dispute_category, int(report.power))
        logger.info(f"Fee: {fee.__str__() + DENOM}")
        await disputes_q.put(Msg(report.reporter, report.query_id, report.meta_id, dispute_category, fee.__str__() + DENOM))
    add_to_table(display)
