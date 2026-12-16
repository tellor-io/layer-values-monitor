"""Catchup logic for processing missed blocks."""

import asyncio
import base64
import hashlib
import json
import logging
import sqlite3
from collections import Counter
from collections.abc import Awaitable, Callable
from typing import Any

from layer_values_monitor.bridge_ledger import get_bridge_ledger
from layer_values_monitor.custom_types import ReportKey
from layer_values_monitor.discord import generic_alert

import aiohttp

# A block fetch can fail transiently (node busy, restarting); a skipped height is an unchecked report.
FETCH_RETRY_ATTEMPTS = 3
FETCH_RETRY_DELAY_SECONDS = 1.0
logger = logging.getLogger(__name__)


class HeightTracker:
    """Track block heights for catch-up and for the silent-socket watchdog.

    `last_height` is the catch-up cursor: it moves when reports are queued or
    processed, and after a catch-up pass. `last_observed_height` moves only from
    NewBlock heartbeats, so a heartbeat-only socket cannot hide a missed report
    by dragging the catch-up cursor forward.
    """

    def __init__(self, max_catchup_blocks: int = 15, chain_id: str | None = None) -> None:
        """Resume at the inclusive inspection boundary when a chain is configured."""
        self.last_height = 0
        self.last_observed_height = 0
        self._gap_start = 0
        self.max_catchup_blocks = max_catchup_blocks
        self._pending: Counter[int] = Counter()
        self._chain_id = chain_id
        self._latest_inspected = 0
        self._floor = 0
        self._saved_height = 0
        self._completed: dict[int, set[ReportKey]] = {}
        if chain_id:
            try:
                db = get_bridge_ledger().conn
                db.execute("CREATE TABLE IF NOT EXISTS report_progress (chain_id TEXT PRIMARY KEY, height INTEGER)")
                db.execute(
                    "CREATE TABLE IF NOT EXISTS report_inspections ("
                    "chain_id TEXT, height INTEGER, tx_hash TEXT, meta_id TEXT, query_id TEXT, reporter TEXT, value TEXT, "
                    "PRIMARY KEY (chain_id, height, tx_hash, meta_id, query_id, reporter, value)) WITHOUT ROWID"
                )
                row = db.execute("SELECT height FROM report_progress WHERE chain_id = ?", (chain_id,)).fetchone()
                if row:
                    self.last_height = self._saved_height = row["height"]
                    # A later completion from another process does not prove the intervening
                    # replay frames have reached this queue yet. Start at the saved boundary.
                    self._latest_inspected = self.last_height
                    for key in db.execute(
                        "SELECT height, tx_hash, meta_id, query_id, reporter, value FROM report_inspections "
                        "WHERE chain_id = ?",
                        (chain_id,),
                    ):
                        self._completed.setdefault(key[0], set()).add(tuple(key))
            except (OSError, sqlite3.Error):
                logger.exception("Could not load report progress. Restart recovery is disabled")
                self._chain_id = None

    @property
    def completed(self) -> set[ReportKey]:
        """Return a snapshot to seed live/replay deduplication on startup."""
        return set().union(*self._completed.values())

    def _save(self, height: int, keys: list[ReportKey] | None = None) -> None:
        # Commit the cursor and the new identities together. Never rewrite a whole
        # block's identities for each newly completed report.
        try:
            db = get_bridge_ledger().conn
            with db:
                if height != self._saved_height:
                    db.execute(
                        "INSERT INTO report_progress (chain_id, height) VALUES (?, ?) "
                        "ON CONFLICT(chain_id) DO UPDATE SET height=excluded.height",
                        (self._chain_id, height),
                    )
                if keys:
                    db.executemany(
                        "INSERT OR IGNORE INTO report_inspections VALUES (?, ?, ?, ?, ?, ?, ?)",
                        ((self._chain_id, *key) for key in keys),
                    )
                if self._completed and min(self._completed) < self._floor:
                    db.execute(
                        "DELETE FROM report_inspections WHERE chain_id = ? AND height < ?", (self._chain_id, self._floor)
                    )
            self._saved_height = height
            while self._completed and min(self._completed) < self._floor:
                del self._completed[min(self._completed)]
        except (OSError, sqlite3.Error):
            logger.exception("Could not save report progress at height %s", height)

    def queued(self, height: int) -> None:
        """Keep unfinished heights eligible without advancing the persisted cursor."""
        if self._chain_id:
            self._floor = max(self._floor, height - self.max_catchup_blocks + 1)
            while self._pending and min(self._pending) < self._floor:
                del self._pending[min(self._pending)]
            if height >= self._floor:
                self._pending[height] += 1

    def inspected(self, keys: list[ReportKey]) -> None:
        """Record completed work, including a partial block or query group."""
        if not self._chain_id:
            return
        new = []
        for key in keys:
            height = key[0]
            # A backlog still gets inspected in full. Only the tail is replayable.
            if height < self._floor:
                continue
            done = self._completed.setdefault(height, set())
            if key in done:
                continue
            done.add(key)
            new.append(key)
            self._pending[height] -= 1
            if self._pending[height] <= 0:
                del self._pending[height]
            self._latest_inspected = max(self._latest_inspected, height)
        if new:
            latest = self._latest_inspected
            cursor = min(latest, min(self._pending, default=latest), self._gap_start or latest)
            self._save(cursor, new)

    def update(self, height: int) -> None:
        """Advance the catch-up cursor. Heartbeats do not call this."""
        if self._chain_id and not self.last_height and not self.last_observed_height:
            self._save(height)  # A crash before the first flush must replay this height.
        if height > self.last_height:
            self.last_height = height

    def observe(self, height: int) -> None:
        """Record a NewBlock heartbeat without moving the catch-up cursor."""
        if self._chain_id and not self.last_height and not self.last_observed_height:
            self._save(height)
        if height > self.last_observed_height:
            self.last_observed_height = height

    @property
    def replay_cursor(self) -> int:
        """Use the last heartbeat before the first report, unless an earlier gap is known."""
        cursor = self.last_height or self.last_observed_height
        return min(cursor, self._gap_start) if cursor and self._gap_start else cursor or self._gap_start

    def remember_gap(self, height: int) -> None:
        """Keep the earliest missed height eligible even when later live reports arrive."""
        if height > 0 and (not self._gap_start or height < self._gap_start):
            self._gap_start = height

    def finish_replay(self, height: int) -> None:
        """Release a remembered gap only after completing the catch-up pass."""
        self.update(height)
        self._gap_start = 0

    def get_missed_range(self, current_height: int) -> tuple[int, int] | None:
        """Get the heights to replay, limited to the newest max_catchup_blocks.

        The range includes the cursor height (the socket may have died partway through that block)
        and the tip. A cursor of 0 means nothing was ever received, so there is nothing to replay.
        """
        start_height = self.replay_cursor
        if start_height <= 0 or current_height < start_height:
            return None
        end_height = current_height
        if end_height - start_height + 1 > self.max_catchup_blocks:
            start_height = end_height - self.max_catchup_blocks + 1
        return (start_height, end_height)


async def send_catchup_alert(msg: str, description: str, logger: logging.Logger) -> None:
    """Send a Discord alert without blocking the loop; a failed alert must not break catch-up."""
    try:
        await asyncio.to_thread(generic_alert, msg, description=description)
    except Exception as e:
        logger.error(f"Failed to send catch-up alert: {e}")


async def get_current_height(uri: str, session: aiohttp.ClientSession | None = None) -> int | None:
    """Get Layer chain height via RPC."""
    rpc_url = f"http://{uri}"
    payload = {"jsonrpc": "2.0", "method": "status", "params": {}, "id": 1}

    async def _query(sess: aiohttp.ClientSession) -> int | None:
        try:
            async with sess.post(rpc_url, json=payload, timeout=aiohttp.ClientTimeout(total=10)) as response:
                if response.status == 200:
                    data = await response.json()
                    return int(data["result"]["sync_info"]["latest_block_height"])
        except Exception:
            return None
        return None

    if session:
        return await _query(session)
    else:
        async with aiohttp.ClientSession() as sess:
            return await _query(sess)


async def query_block_events(
    uri: str, height: int, logger: logging.Logger, session: aiohttp.ClientSession | None = None
) -> dict[str, Any] | None:
    """Query block events for a specific height via RPC with fallback to curl."""
    return await _query_height_rpc(uri, "block_results", height, logger, session)


async def query_block_txs(
    uri: str, height: int, logger: logging.Logger, session: aiohttp.ClientSession | None = None
) -> list[str] | None:
    """Return the block's raw txs (base64), index-aligned with block_results' txs_results."""
    result = await _query_height_rpc(uri, "block", height, logger, session)
    if not result:
        return None
    return ((result.get("block") or {}).get("data") or {}).get("txs") or []


async def _query_height_rpc(
    uri: str, method: str, height: int, logger: logging.Logger, session: aiohttp.ClientSession | None = None
) -> dict[str, Any] | None:
    """Call a height-keyed JSON-RPC method, falling back to curl."""
    rpc_url = f"http://{uri}"
    payload = {"jsonrpc": "2.0", "method": method, "params": {"height": str(height)}, "id": 1}

    async def _query_with_session(sess: aiohttp.ClientSession) -> dict[str, Any] | None:
        try:
            async with sess.post(rpc_url, json=payload, timeout=aiohttp.ClientTimeout(total=10)) as response:
                if response.status == 200:
                    data = await response.json()
                    return data.get("result")
        except Exception as e:
            logger.warning(f"aiohttp failed for height {height}: {e}, trying curl fallback")
        return None

    # Try aiohttp first
    if session:
        result = await _query_with_session(session)
        if result:
            return result
    else:
        async with aiohttp.ClientSession() as sess:
            result = await _query_with_session(sess)
            if result:
                return result

    # Fallback to curl command (async)
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            "curl",
            "-s",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            json.dumps(payload),
            rpc_url,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)

        if proc.returncode == 0:
            data = json.loads(stdout.decode())
            return data.get("result")
        else:
            logger.warning(f"curl failed for height {height}: {stderr.decode()}")
    except TimeoutError:
        logger.warning(f"curl timeout for height {height}")
        if proc:
            proc.kill()
            await proc.wait()
    except asyncio.CancelledError:
        # Cancelled (e.g. the watchdog task): do not leave curl running.
        if proc and proc.returncode is None:
            proc.kill()
        raise
    except Exception as e:
        logger.warning(f"curl fallback failed for height {height}: {e}")

    return None


def _tx_hash(txs: list[str] | None, tx_index: int) -> str | None:
    """CometBFT tx hash (uppercase hex sha256 of the raw tx), or None if the index is unavailable."""
    if txs is None or tx_index >= len(txs):
        return None
    try:
        return hashlib.sha256(base64.b64decode(txs[tx_index])).hexdigest().upper()
    except (ValueError, TypeError):
        return None


async def _fetch_with_retry(fetch: Callable[[], Awaitable[Any]], logger: logging.Logger, what: str) -> Any:
    """Await fetch() until it returns a non-None result, retrying a few times with a short delay."""
    for attempt in range(1, FETCH_RETRY_ATTEMPTS + 1):
        result = await fetch()
        if result is not None:
            return result
        if attempt < FETCH_RETRY_ATTEMPTS:
            logger.warning(f"Fetching {what} failed (attempt {attempt}/{FETCH_RETRY_ATTEMPTS}), retrying")
            await asyncio.sleep(FETCH_RETRY_DELAY_SECONDS)
    return None


async def process_missed_blocks(
    uri: str, start_height: int, end_height: int, raw_data_q: asyncio.Queue, logger: logging.Logger
) -> bool:
    """Process missed blocks by extracting all new_report events first, then processing chronologically.

    Returns ``False`` when one or more heights could not be fetched or decoded.
    Callers must retain their replay cursor in that case so a later reconnect can
    retry the unchecked heights.
    """
    logger.info(f"🔄 Processing missed blocks {start_height}-{end_height}")

    # Create a single session for all block queries
    async with aiohttp.ClientSession() as session:
        # Get all new_report events from missed blocks
        all_new_reports = []
        unchecked_heights: list[int] = []
        for height in range(start_height, end_height + 1):
            block_events = await _fetch_with_retry(
                lambda h=height: query_block_events(uri, h, logger, session), logger, f"block_results {height}"
            )
            if not block_events:
                unchecked_heights.append(height)
                continue

            # Collect first: the block is only fetched for heights that contain a new_report.
            height_reports = []
            for tx_index, tx_result in enumerate(block_events.get("txs_results") or []):
                for event in (tx_result or {}).get("events") or []:
                    if event.get("type") == "new_report":
                        height_reports.append((tx_index, event))
            if not height_reports:
                continue

            txs = await _fetch_with_retry(
                lambda h=height: query_block_txs(uri, h, logger, session), logger, f"block {height}"
            )
            if txs is None:
                unchecked_heights.append(height)
                continue

            for tx_index, event in height_reports:
                tx_hash = _tx_hash(txs, tx_index)
                if tx_hash is None:
                    # tx.hash keys the bridge journal, so never invent one.
                    logger.warning(f"Skipping new_report at height {height}: no tx hash for tx index {tx_index}")
                    if height not in unchecked_heights:
                        unchecked_heights.append(height)
                    continue

                # Same shape as a live Tx frame so raw_data_queue_handler reads it unchanged.
                attributes = {}
                for attr in event.get("attributes") or []:
                    if attr.get("key") is not None:
                        attributes[f"new_report.{attr['key']}"] = [attr.get("value")]
                attributes["tx.height"] = [str(height)]
                attributes["tx.hash"] = [tx_hash]

                all_new_reports.append({"height": height, "tx_index": tx_index, "attributes": attributes, "event": event})

        if unchecked_heights:
            heights = ", ".join(str(h) for h in unchecked_heights)
            logger.error(f"Catch-up could not check reports at heights: {heights}")
            await send_catchup_alert(
                f"Catch-up could not fetch or decode these blocks, so their reports were NOT checked: {heights}",
                "⚠️ **CATCH-UP INCOMPLETE**",
                logger,
            )

        # Sort all events chronologically by height, then by tx_index within same block
        all_new_reports.sort(key=lambda x: (x["height"], x["tx_index"]))

        # Process events in batches chronologically
        BATCH_SIZE = 10  # Process events in batches of 10
        total_events = len(all_new_reports)

        logger.info(f"📊 Extracted {total_events} new_report events from {end_height - start_height + 1} blocks")

        if total_events == 0:
            logger.info("ℹ️ No new_report events found in missed blocks - nothing to process")
            return not unchecked_heights

        # log events per block
        events_by_height = {}
        for event in all_new_reports:
            height = event["height"]
            if height not in events_by_height:
                events_by_height[height] = 0
            events_by_height[height] += 1

        for height in sorted(events_by_height.keys()):
            count = events_by_height[height]
            logger.info(f"  📦 Block {height}: {count} new_report event{'s' if count > 1 else ''}")

        for i in range(0, total_events, BATCH_SIZE):
            batch = all_new_reports[i : i + BATCH_SIZE]
            batch_heights = [event["height"] for event in batch]

            logger.info(
                f"🔄 Processing batch {i // BATCH_SIZE + 1}: heights {min(batch_heights)}-"
                f"{max(batch_heights)} ({len(batch)} events)"
            )

            # process each event in the batch
            for event_data in batch:
                ws_format = {
                    "result": {
                        "events": event_data["attributes"],
                        "data": {"type": "tendermint/event/NewBlockEvents"},
                    }
                }
                await raw_data_q.put(ws_format)

            # Let consumers run without imposing a fixed 100 events/second ceiling.
            if i + BATCH_SIZE < total_events:
                await asyncio.sleep(0)

        logger.info(f"✅ Completed processing {total_events} new_report events from blocks {start_height}-{end_height}")
        return not unchecked_heights
