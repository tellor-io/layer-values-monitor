"""Tier 2: in-process reconciliation of bridge deposit reports.

Tier 1 (inspect_trbbridge_reports in monitor.py) records a match immediately and leaves a
zero-struct or mismatch unverified for this task. This task periodically:

  a) re-reads EVERY `unverified` row each cycle, FOREVER — no retry cap, no expiry. The
     60s confirm-read discipline (shared get_bridge_verdict helper, confirm=True) decides good/bad;
     nothing but good/bad ends the retry loop,
  b) escalates anything still unverified near the 12-hour mark, when the deposit becomes claimable,
  c) re-queues disputes the in-memory queue lost (restart) or that failed to submit, within limits.

A report can be disputed until it is 21 days old; 12h is only when the deposit becomes claimable.

Terminal statuses (good, bad) are never rechecked; rows are kept for audit
(bridge volume is tiny).
"""

import asyncio
import json
import logging
import time

from layer_values_monitor.bridge_ledger import (
    CLAIMABLE_HOURS,
    DISPUTE_FAILED,
    DISPUTE_PENDING,
    DISPUTE_RESUBMIT_HOURS,
    DISPUTE_SUBMIT_MARGIN_HOURS,
    DISPUTE_WINDOW_HOURS,
    MAX_DISPUTE_ATTEMPTS,
    STATUS_GOOD,
    STATUS_UNVERIFIED,
    BridgeLedger,
    get_bridge_ledger,
    get_reconcile_interval,
)
from layer_values_monitor.bridge_networks import resolve_bridge_chain_id
from layer_values_monitor.config_watcher import ConfigWatcher
from layer_values_monitor.constants import DENOM
from layer_values_monitor.custom_types import DisputeCategory, Metrics, Msg
from layer_values_monitor.discord import bridge_ledger_alert
from layer_values_monitor.dispute import equality_dispute_category
from layer_values_monitor.trb_bridge import get_bridge_verdict, make_provider_builder

DESC_RESOLVED = "🌉 **BRIDGE REPORT RESOLVED**"
DESC_DISPUTED = "🌉 **BRIDGE REPORT DISPUTED**"
DESC_BAD_NOT_DISPUTED = "🌉 **BRIDGE REPORT BAD: NO DISPUTE SENT, DISPUTE BY HAND IF WARRANTED**"
DESC_LATE_VERDICT = "🌉 **BRIDGE LATE VERDICT: BAD (dispute window missed)**"
DESC_DISPUTE_MANUAL = "🚨 **BRIDGE DISPUTE NOT SUBMITTED: DISPUTE BY HAND**"
DESC_LEDGER_UNAVAILABLE = "🚨 **BRIDGE LEDGER UNAVAILABLE, REPORTS NOT BEING VERIFIED**"
DESC_ESCALATION = "🚨 **BRIDGE REPORT STILL UNVERIFIED — DEPOSIT ABOUT TO BECOME CLAIMABLE**"

# Stop submitting a little before the chain's 21-day limit so the tx can still land.
_SUBMIT_DEADLINE_S = (DISPUTE_WINDOW_HOURS - DISPUTE_SUBMIT_MARGIN_HOURS) * 3600


def _now() -> float:
    return time.time()


def _claimed_note(report_ts: float, at: float) -> str:
    """Warning appended to bad-report alerts once the deposit could already have been claimed."""
    if at - report_ts > CLAIMABLE_HOURS * 3600:
        return f" The deposit became claimable {CLAIMABLE_HOURS}h after the report and may already have been claimed."
    return ""


def _equality_dispute_category(metrics: Metrics | None) -> DisputeCategory | None:
    """Resolve the equality dispute category the way inspect() does.

    is_disputable gates equality disputes on warning_threshold > 0, and the category is
    named by whichever threshold is set to 1.0. All-zero thresholds (the example/rollout
    config) mean disputes are DISABLED — return None.

    """
    if metrics is None or metrics.metric.lower() != "equality":
        return None
    if metrics.warning_threshold <= 0:
        return None  # dispute gate disabled (LVM equality semantics)
    return equality_dispute_category(metrics)


async def _recheck_row(
    row: dict,
    ledger: BridgeLedger,
    disputes_q: asyncio.Queue,
    config_watcher: ConfigWatcher | None,
    logger: logging.Logger,
    chain_id: int,
    confirm_delay_s: float | None = None,
) -> None:
    """Re-verify one `unverified` row with the shared read/confirm verdict helper.

    Verdicts: ok -> good (+ resolved alert); bad -> bad (+ dispute if still inside the
    21-day window, late-verdict alert otherwise); unavailable -> stay unverified and retry
    forever (this row was already alerted when it was recorded).
    """
    tx_hash = row["tx_hash"]
    row_id = row["id"]
    contract = row["contract_address"]
    deposit_id = row["deposit_id"]
    reported = json.loads(row["reported_json"]) if row["reported_json"] else None
    if not contract or deposit_id is None or reported is None:
        return

    provider_builder = make_provider_builder(chain_id, logger=logger)
    verdict, trusted = await get_bridge_verdict(
        provider_builder,
        contract,
        deposit_id,
        reported,
        confirm_delay_s=confirm_delay_s,
        report_ts=row["report_ts"],
        logger=logger,
    )

    if verdict == "ok":
        ledger.set_status(row_id, STATUS_GOOD, error="recheck matched the on-chain deposit")
        bridge_ledger_alert(
            DESC_RESOLVED,
            {
                "Tx Hash": tx_hash,
                "Deposit ID": deposit_id,
                "QueryId": row["query_id"],
                "Detail": f"retried after {row['retries'] or 0} failed read(s); report matches the on-chain deposit",
            },
        )
        return

    if verdict == "bad":
        # The confirm read takes a minute or more, so the deadline uses the clock read now.
        verdict_at = _now()
        error = "confirm read still zero-struct/mismatch vs report"
        if verdict_at >= row["report_ts"] + _SUBMIT_DEADLINE_S:
            ledger.set_bad(row_id, error, verdict_at, dispute_pending=False)
            bridge_ledger_alert(
                DESC_LATE_VERDICT,
                {
                    "Tx Hash": tx_hash,
                    "Deposit ID": deposit_id,
                    "QueryId": row["query_id"],
                    "Reporter": row["reporter"] or "?",
                    "Meta ID": row["meta_id"],
                    "Detail": f"BAD, but the {DISPUTE_WINDOW_HOURS // 24}-day dispute window closed before a verdict"
                    + _claimed_note(row["report_ts"], verdict_at),
                },
            )
            return

        category, reason, metrics = _dispute_permission(row, config_watcher, logger)
        # Verdict and the intent to dispute land in one UPDATE, before anything is queued.
        ledger.set_bad(row_id, error, verdict_at, dispute_pending=category is not None)
        queued = category is not None
        if queued:
            await _enqueue_dispute(row, category, disputes_q, logger)
        # Alert-only operators must still hear about a confirmed bad report (dispute by hand).
        if queued or metrics is None or metrics.alert_threshold > 0:
            detail = "confirm read confirms mismatch; dispute queued" if queued else f"no dispute sent: {reason}"
            details = {
                "Tx Hash": tx_hash,
                "Deposit ID": deposit_id,
                "QueryId": row["query_id"],
                "Reporter": row["reporter"] or "?",
                "Power": row["power"] or "?",
                "Reported": reported,
                "On-chain": trusted,
                "Meta ID": row["meta_id"],
                "Detail": detail + _claimed_note(row["report_ts"], verdict_at),
            }
            bridge_ledger_alert(DESC_DISPUTED if queued else DESC_BAD_NOT_DISPUTED, details)
        return

    if verdict == "pending":
        # No finalized block newer than the report yet: not a failed read, so no retry bump.
        ledger.set_status(row_id, STATUS_UNVERIFIED, error="waiting for a finalized block newer than the report")
        return

    # "unavailable": RPC loss survives rotation; stay unverified and keep trying forever.
    ledger.set_status(row_id, STATUS_UNVERIFIED, error="rpc_error", bump_retries=True)


def _dispute_permission(
    row: dict, config_watcher: ConfigWatcher | None, logger: logging.Logger
) -> tuple[DisputeCategory | None, str, Metrics | None]:
    """Whether the CURRENT config lets this row be disputed: (category, reason if not, metrics).

    Used for fresh verdicts and for every re-queue, so a config change (disputes disabled, type
    deprecated) is honoured before any money is spent. The row's `bad` verdict is recorded
    regardless; a disabled-dispute config (threshold 0.0) or deprecated type only queues nothing.
    """
    metrics = None
    if config_watcher is not None:
        try:
            metrics = config_watcher.get_metrics_for_query(row["query_id"], row["query_type"])
        except Exception as e:
            logger.error(f"bridge dispute: config lookup failed for {row['query_id'][:16]}...: {e}")

    if config_watcher is not None and config_watcher.is_deprecated_query_type(row["query_type"]):
        logger.info(f"bridge dispute {row['tx_hash'][:16]}: marked bad but query type is deprecated")
        return None, "query type deprecated", metrics

    category = _equality_dispute_category(metrics)
    if category is None:
        logger.info(f"bridge dispute {row['tx_hash'][:16]}: marked bad but disputes disabled (threshold 0.0)")
        reason = "disputes disabled by config" if metrics is not None else "no config for the query type"
        return None, reason, metrics
    return category, "", metrics


async def _enqueue_dispute(row: dict, category: DisputeCategory, disputes_q: asyncio.Queue, logger: logging.Logger) -> None:
    from layer_values_monitor.dispute import determine_dispute_fee

    fee = determine_dispute_fee(category, int(row["power"] or 0))
    msg = Msg(row["reporter"], row["query_id"], row["meta_id"], category, fee.__str__() + DENOM, ledger_id=row["id"])
    await disputes_q.put(msg)
    logger.info(f"🌉 Bridge reconciler queued {category} dispute for {row['tx_hash'][:16]}... (fee {fee}{DENOM})")


async def _alert_manual_dispute(row: dict, reason: str, ledger: BridgeLedger, logger: logging.Logger) -> None:
    """One alert per row, ever (persisted flag): the operator has to dispute by hand."""
    if not ledger.claim_dispute_alert(row["id"]):
        return
    try:
        bridge_ledger_alert(
            DESC_DISPUTE_MANUAL,
            {
                "Tx Hash": row["tx_hash"],
                "Deposit ID": row["deposit_id"],
                "QueryId": row["query_id"],
                "Reporter": row["reporter"] or "?",
                "Power": row["power"] or "?",
                "Meta ID": row["meta_id"],
                # A timed-out submission may still have landed, so look before paying again.
                "Detail": f"no automatic dispute will be submitted: {reason}; check the chain for an existing "
                "dispute, then dispute by hand if warranted",
            },
        )
    except Exception as e:
        logger.error(f"bridge manual-dispute alert failed for {row['tx_hash'][:16]}...: {e}")


async def requeue_disputes(
    ledger: BridgeLedger,
    disputes_q: asyncio.Queue,
    config_watcher: ConfigWatcher | None,
    logger: logging.Logger,
    now: float,
    recover_pending: bool,
) -> None:
    """Re-queue bad rows whose dispute was lost (restart) or failed, within strict limits.

    `pending` rows are only re-queued before a process has queued anything itself (the queue was in
    memory, so anything pending then is orphaned); later in the same process they may be in flight.
    `failed` rows are retried every cycle until MAX_DISPUTE_ATTEMPTS. Both stop DISPUTE_RESUBMIT_HOURS
    after the verdict, and every re-queue re-checks the current config like a fresh verdict.
    """
    # Read both lists before queueing anything: re-queueing a failed row marks it pending, and
    # reading pending rows after that would queue the same dispute twice.
    rows = ledger.open_disputes(DISPUTE_PENDING) if recover_pending else []
    rows += ledger.open_disputes(DISPUTE_FAILED)
    for row in rows:
        try:
            await _requeue_one(row, ledger, disputes_q, config_watcher, logger, now)
        except Exception as e:
            logger.error(f"bridge dispute requeue failed for {row['tx_hash'][:16]}...: {e}")


async def _requeue_one(
    row: dict,
    ledger: BridgeLedger,
    disputes_q: asyncio.Queue,
    config_watcher: ConfigWatcher | None,
    logger: logging.Logger,
    now: float,
) -> None:
    verdict_ts = row["verdict_ts"] if row["verdict_ts"] is not None else row["state_ts"]
    if row["dispute_status"] == DISPUTE_FAILED and row["dispute_attempts"] >= MAX_DISPUTE_ATTEMPTS:
        reason = f"{row['dispute_attempts']} submission attempts failed"
    elif now - verdict_ts > DISPUTE_RESUBMIT_HOURS * 3600:
        reason = f"more than {DISPUTE_RESUBMIT_HOURS}h since the verdict; not re-submitting automatically"
    elif now >= row["report_ts"] + _SUBMIT_DEADLINE_S:
        reason = "the dispute window is about to close"
    else:
        category, reason, _ = _dispute_permission(row, config_watcher, logger)
        if category is not None:
            if row["dispute_status"] == DISPUTE_FAILED:
                ledger.mark_dispute_pending(row["id"])
            await _enqueue_dispute(row, category, disputes_q, logger)
            return
        reason = f"disputes no longer permitted by config ({reason})"
    await _alert_manual_dispute(row, reason + _claimed_note(row["report_ts"], now), ledger, logger)


async def check_deadlines(
    ledger: BridgeLedger,
    logger: logging.Logger,
    now: float | None = None,
    hours: float = CLAIMABLE_HOURS,
) -> None:
    """One-time escalation: still unverified ~10h in means the deposit is about to become claimable."""
    now = time.time() if now is None else now

    for row in ledger.near_deadline(now=now, hours=hours):
        hours_left = max(0.0, (row["report_ts"] + hours * 3600 - now) / 3600)
        bridge_ledger_alert(
            DESC_ESCALATION,
            {
                "Tx Hash": row["tx_hash"],
                "Deposit ID": row["deposit_id"],
                "QueryId": row["query_id"],
                "Detail": (
                    f"no verdict yet (last error: {row['last_error']}); report still unverified and the "
                    f"deposit becomes claimable in {hours_left:.1f}h (disputes stay possible for "
                    f"{DISPUTE_WINDOW_HOURS // 24} days, but a claimed deposit is hard to undo)"
                ),
            },
        )
        ledger.mark_escalated(row["id"])


async def run_reconcile_cycle(
    ledger: BridgeLedger,
    disputes_q: asyncio.Queue,
    config_watcher: ConfigWatcher | None,
    logger: logging.Logger,
    interval: float | None = None,
    chain_id: int | None = None,
    now: float | None = None,
    confirm_delay_s: float | None = None,
    recover_pending: bool = False,
) -> bool:
    """One full reconciler pass: dispute re-queues, rechecks, then deadline escalation.

    recover_pending is True until a process's first successful re-queue pass (see
    requeue_disputes). Returns False only when that recovery pass failed: the rest of the cycle is
    then skipped, because a dispute queued now would look orphaned to the next recovery attempt.
    """
    now = time.time() if now is None else now
    chain_id = chain_id if chain_id is not None else resolve_bridge_chain_id(logger=logger)
    if interval is None:
        interval = get_reconcile_interval()

    try:
        await requeue_disputes(ledger, disputes_q, config_watcher, logger, now, recover_pending)
    except Exception as e:
        logger.error(f"bridge dispute requeue pass failed: {e}")
        if recover_pending:
            return False

    due = ledger.due_for_recheck(now=now, interval=interval)
    if due:
        logger.info(f"bridge reconciler: rechecking {len(due)} row(s)")
    for row in due:
        try:
            await _recheck_row(row, ledger, disputes_q, config_watcher, logger, chain_id, confirm_delay_s=confirm_delay_s)
        except Exception as e:
            logger.error(f"bridge recheck failed for {row['tx_hash'][:16]}...: {e}")

    try:
        await check_deadlines(ledger, logger, now=now)
    except Exception as e:
        logger.error(f"bridge deadline check failed: {e}")
    return True


async def bridge_reconcile_loop(
    disputes_q: asyncio.Queue,
    config_watcher: ConfigWatcher | None,
    logger: logging.Logger,
    ledger: BridgeLedger | None = None,
    interval: float | None = None,
) -> None:
    """Long-running Tier 2 task (started from main.py alongside the queue handlers).

    Runs one cycle immediately on start (check-on-start rule), then every interval.
    """
    if interval is None:
        interval = get_reconcile_interval()
    logger.info(f"🌉 Bridge reconciler started (interval {interval:.0f}s)")

    first = True
    recover_pending = True  # only until this process has re-queued the 'pending' disputes it inherited
    open_failure_alerted = False
    while True:
        try:
            if not first:
                await asyncio.sleep(interval)
            first = False
            if ledger is None:
                # Inside the loop: an unopenable ledger must not take down the whole monitor.
                try:
                    ledger = get_bridge_ledger()
                except Exception as e:
                    logger.error(f"Bridge reconciler cannot open the ledger, retrying in {interval:.0f}s: {e}")
                    if not open_failure_alerted:
                        open_failure_alerted = True
                        try:
                            bridge_ledger_alert(
                                DESC_LEDGER_UNAVAILABLE,
                                {"Detail": f"bridge reports are NOT being verified until the ledger opens: {e}"},
                            )
                        except Exception as alert_err:
                            logger.error(f"Bridge ledger alert failed: {alert_err}")
                    continue
                logger.info(f"Bridge reconciler ledger: {ledger.path}")
            recovered = await run_reconcile_cycle(
                ledger, disputes_q, config_watcher, logger, interval=interval, recover_pending=recover_pending
            )
            if recovered:
                recover_pending = False
        except asyncio.CancelledError:
            logger.info("Bridge reconciler cancelled, shutting down")
            raise
        except Exception as e:
            # The loop itself must never die: one bad cycle is logged and retried next interval.
            logger.error(f"Bridge reconcile cycle failed: {e}")
