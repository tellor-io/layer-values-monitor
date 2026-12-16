"""Persistent SQLite ledger for TRBBridge/TRBBridgeV2 deposit report verification.

This is the daemon's only durable state for bridge reports: every Layer-side bridge
report gets a row (Tier 1), and the reconciler task advances row statuses (Tier 2)
until the report is terminal. WAL mode gives crash recovery without write discipline;
the UNIQUE(tx_hash, query_id, reporter, reported_json) constraint is the idempotency guard for
catch-up replays. One tx can carry several reports, so tx_hash alone is not an identity.

Schema:
    bridge_alerts    durable notifications awaiting or recording delivery to Discord
    bridge_deposits  one row per Layer report (integer id; unique per tx_hash/query/reporter/value)
"""

import json
import logging
import math
import os
import sqlite3
import time
from pathlib import Path

logger = logging.getLogger(__name__)

# Row statuses — exactly three, by design. Nothing is terminal except good/bad;
# unverified rows are retried by the reconciler forever until a real verdict.
STATUS_UNVERIFIED = "unverified"  # no verdict yet (RPC dead, or migrated from old statuses)
STATUS_GOOD = "good"  # trusted value matched the report (terminal)
STATUS_BAD = "bad"  # mismatch/zero-struct confirmed on the 60s confirm read (terminal)

TERMINAL_STATUSES = frozenset({STATUS_GOOD, STATUS_BAD})
RECHECK_STATUSES = (STATUS_UNVERIFIED,)

# Dispute lifecycle of a bad row (NULL for rows that never queue a dispute, e.g. migrated ones).
# "submitted" means the broadcast was accepted (CheckTx code 0), not that the dispute is proven final.
DISPUTE_PENDING = "pending"  # queued (or about to be); the queue is in memory, so a restart loses it
DISPUTE_SUBMITTED = "submitted"
DISPUTE_FAILED = "failed"
DISPUTE_EXISTING = "existing"

# The chain accepts a dispute until the report is 21 days old. The 12h mark is only when a bridge
# deposit becomes claimable (a claimed deposit is hard to undo), not the end of the dispute window.
DISPUTE_WINDOW_HOURS = 21 * 24
DISPUTE_SUBMIT_MARGIN_HOURS = 1  # stop submitting this long before the window closes
CLAIMABLE_HOURS = 12
# Bound local retries independently of the Layer preflight. Another operator
# may already have disputed the same report well before our verdict.
DISPUTE_RESUBMIT_HOURS = 12
MAX_DISPUTE_ATTEMPTS = 3

# Defaults (overridable via env in the callers)
DEFAULT_RECONCILE_INTERVAL = 120  # seconds between reconciler cycles

DEFAULT_LEDGER_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "data", "bridge_ledger.db"
)


def default_ledger_path() -> str:
    """Ledger path from BRIDGE_LEDGER_PATH env, default ./data/bridge_ledger.db."""
    return os.getenv("BRIDGE_LEDGER_PATH", DEFAULT_LEDGER_PATH)


def get_reconcile_interval() -> float:
    """Reconciler interval from BRIDGE_RECONCILE_INTERVAL; a bad value falls back to the default.

    Must never raise: the reconciler shares a gather() with the whole monitor.
    """
    raw = os.getenv("BRIDGE_RECONCILE_INTERVAL")
    if raw is None or not raw.strip():
        return float(DEFAULT_RECONCILE_INTERVAL)
    try:
        value = float(raw)
    except ValueError:
        value = float("nan")
    if not math.isfinite(value) or value <= 0:
        logger.warning(f"BRIDGE_RECONCILE_INTERVAL={raw!r} is not a number > 0; using {DEFAULT_RECONCILE_INTERVAL}s")
        return float(DEFAULT_RECONCILE_INTERVAL)
    return value


_TABLE_DDL = """
CREATE TABLE {name} (
    id               INTEGER PRIMARY KEY,
    tx_hash          TEXT NOT NULL,
    query_id         TEXT NOT NULL,
    query_type       TEXT NOT NULL,
    contract_address TEXT,
    deposit_id       INTEGER,
    reported_json    TEXT NOT NULL DEFAULT '',
    status           TEXT NOT NULL,
    state_ts         REAL NOT NULL,
    report_ts        REAL NOT NULL,
    retries          INTEGER NOT NULL DEFAULT 0,
    last_error       TEXT,
    reporter         TEXT NOT NULL DEFAULT '',
    power            TEXT,
    meta_id          TEXT,
    escalated        INTEGER NOT NULL DEFAULT 0,
    dispute_status   TEXT,
    dispute_attempts INTEGER NOT NULL DEFAULT 0,
    dispute_tx       TEXT,
    verdict_ts       REAL,
    dispute_alerted  INTEGER NOT NULL DEFAULT 0,
    UNIQUE (tx_hash, query_id, reporter, reported_json)
)
"""

_ALERT_TABLE_DDL = """
CREATE TABLE IF NOT EXISTS bridge_alerts (
    id              INTEGER PRIMARY KEY,
    bridge_id       INTEGER NOT NULL,
    description     TEXT NOT NULL,
    details_json    TEXT NOT NULL,
    created_ts      REAL NOT NULL,
    delivered       INTEGER NOT NULL DEFAULT 0,
    delivered_ts    REAL,
    UNIQUE (bridge_id, description, details_json)
)
"""

# Columns carried over from the old tx_hash-keyed table. The key parts that were nullable become ''
# so the UNIQUE constraint holds (SQLite treats NULLs as distinct).
_ROW_COLUMNS = (
    "tx_hash", "query_id", "query_type", "contract_address", "deposit_id", "reported_json", "status",
    "state_ts", "report_ts", "retries", "last_error", "reporter", "power", "meta_id", "escalated",
)  # fmt: skip
_KEY_TEXT_COLUMNS = ("reporter", "reported_json")


class BridgeLedger:
    """SQLite-backed journal of bridge deposit reports."""

    def __init__(self, path: str | None = None) -> None:
        """Open (and create if needed) the ledger database at path."""
        self.path = path or default_ledger_path()
        resolved = Path(self.path).expanduser().resolve()
        resolved.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(resolved)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self._create_schema()

    def _table_columns(self) -> list[str]:
        return [r["name"] for r in self.conn.execute("PRAGMA table_info(bridge_deposits)")]

    def _create_schema(self) -> None:
        columns = self._table_columns()
        if not columns:
            self.conn.execute(_TABLE_DDL.format(name="bridge_deposits"))
        elif "id" not in columns:
            self._rebuild_with_row_ids(columns)
        self.conn.executescript(
            """
            DROP TABLE IF EXISTS eth_deposits;
            DROP TABLE IF EXISTS meta;
            """
        )
        self.conn.execute(_ALERT_TABLE_DDL)
        # one-time status migration to the three-status vocabulary. Old stranded statuses
        # map to `unverified` on purpose: previously-terminal rows resume retrying.
        self.conn.execute(
            """
            UPDATE bridge_deposits SET status = CASE status
              WHEN 'verified_ok' THEN 'good' WHEN 'resolved_lag' THEN 'good'
              WHEN 'disputed' THEN 'bad'
              WHEN 'unverifiable' THEN 'unverified' WHEN 'expired_unresolved' THEN 'unverified'
              WHEN 'mismatch_pending' THEN 'unverified'
              ELSE status END
            WHERE status IN ('verified_ok','resolved_lag','disputed','unverifiable','expired_unresolved',
                             'mismatch_pending')
            """
        )
        self.conn.commit()

    def _rebuild_with_row_ids(self, old_columns: list[str]) -> None:
        """Move a tx_hash-keyed table to the id-keyed schema in ONE transaction.

        executescript() commits implicitly, so the transaction is driven by hand: a crash or error
        anywhere rolls back to the untouched old table, and reopening simply retries.
        """
        self.conn.commit()
        previous = self.conn.isolation_level
        self.conn.isolation_level = None  # manual BEGIN/COMMIT
        try:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                self.conn.execute("DROP TABLE IF EXISTS bridge_deposits_new")
                self.conn.execute(_TABLE_DDL.format(name="bridge_deposits_new"))
                shared = [c for c in _ROW_COLUMNS if c in old_columns]
                select = ", ".join(f"COALESCE({c}, '')" if c in _KEY_TEXT_COLUMNS else c for c in shared)
                self.conn.execute(
                    f"INSERT INTO bridge_deposits_new ({', '.join(shared)}) "
                    f"SELECT {select} FROM bridge_deposits ORDER BY rowid"
                )
                self.conn.execute("DROP TABLE bridge_deposits")
                self.conn.execute("ALTER TABLE bridge_deposits_new RENAME TO bridge_deposits")
                self.conn.execute("COMMIT")
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
        finally:
            self.conn.isolation_level = previous

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self.conn.close()

    # ------------------------------------------------------------------
    # bridge_deposits
    # ------------------------------------------------------------------

    def upsert_report(
        self,
        tx_hash: str,
        query_id: str,
        query_type: str,
        deposit_id: int | None,
        reported_value: dict | None,
        status: str,
        report_ts: float,
        contract_address: str | None = None,
        reporter: str | None = None,
        power: str | None = None,
        meta_id: str | None = None,
        last_error: str | None = None,
        state_ts: float | None = None,
    ) -> bool:
        """Insert a report row. Idempotent: an existing identical report (catch-up replay) is left untouched.

        Identity is (tx_hash, query_id, reporter, reported value): one tx can carry several reports.
        Returns True when a new row was inserted, False when the row already existed.
        """
        cur = self.conn.execute(
            """
            INSERT INTO bridge_deposits
                (tx_hash, query_id, query_type, contract_address, deposit_id, reported_json,
                 status, state_ts, report_ts, retries, last_error, reporter, power, meta_id,
                 escalated)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, 0)
            ON CONFLICT(tx_hash, query_id, reporter, reported_json) DO NOTHING
            """,
            (
                tx_hash,
                query_id,
                query_type,
                contract_address,
                deposit_id,
                _reported_text(reported_value),
                status,
                time.time() if state_ts is None else state_ts,
                report_ts,
                last_error,
                reporter or "",
                power,
                meta_id,
            ),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def set_status(self, row_id: int, status: str, error: str | None = None, bump_retries: bool = False) -> None:
        """Advance a row's status; state_ts is refreshed for due_for_recheck timing."""
        self.conn.execute(
            """
            UPDATE bridge_deposits
            SET status = ?,
                state_ts = ?,
                last_error = COALESCE(?, last_error),
                retries = retries + ?
            WHERE id = ?
            """,
            (status, time.time(), error, 1 if bump_retries else 0, row_id),
        )
        self.conn.commit()

    def set_bad(
        self,
        row_id: int,
        error: str,
        now: float,
        dispute_pending: bool,
        *,
        alert: tuple[str, dict] | None = None,
    ) -> None:
        """Record a bad verdict and, in the SAME update, mark its dispute pending.

        One statement means a crash can never leave a bad row without a recorded intent to dispute:
        a restart finds the row `pending` and re-queues it (the queue itself is in memory).

        When ``alert`` is provided, the alert payload is staged in the same SQLite transaction as
        the verdict. A Discord outage therefore cannot lose an alert between recording the verdict
        and attempting delivery.
        """
        with self.conn:
            self.conn.execute(
                """
                UPDATE bridge_deposits
                SET status = ?, state_ts = ?, last_error = ?, verdict_ts = ?, dispute_status = ?
                WHERE id = ?
                """,
                (STATUS_BAD, now, error, now, DISPUTE_PENDING if dispute_pending else None, row_id),
            )
            if alert is not None:
                self._stage_alert(row_id, alert)

    def get(self, tx_hash: str) -> dict | None:
        """First bridge report row (lowest id) of a tx_hash; a tx may carry several, see find()."""
        row = self.conn.execute("SELECT * FROM bridge_deposits WHERE tx_hash = ? ORDER BY id", (tx_hash,)).fetchone()
        return dict(row) if row else None

    def get_by_id(self, row_id: int) -> dict | None:
        """Fetch one bridge report row by its id."""
        row = self.conn.execute("SELECT * FROM bridge_deposits WHERE id = ?", (row_id,)).fetchone()
        return dict(row) if row else None

    def find(self, tx_hash: str, query_id: str, reporter: str | None, reported_value: dict | None) -> dict | None:
        """Fetch the row for one exact report identity, or None."""
        row = self.conn.execute(
            "SELECT * FROM bridge_deposits WHERE tx_hash = ? AND query_id = ? AND reporter = ? AND reported_json = ?",
            (tx_hash, query_id, reporter or "", _reported_text(reported_value)),
        ).fetchone()
        return dict(row) if row else None

    def due_for_recheck(self, now: float | None = None, interval: float = DEFAULT_RECONCILE_INTERVAL) -> list[dict]:
        """Unverified rows whose status hasn't been revisited within the reconcile interval.

        This throttle (state_ts <= now - interval) IS the retry-forever rule: unverified rows
        come back every cycle with no retry cap and no expiry — only good/bad end the loop.
        """
        now = time.time() if now is None else now
        rows = self.conn.execute(
            f"""
            SELECT * FROM bridge_deposits
            WHERE status IN ({", ".join("?" * len(RECHECK_STATUSES))})
              AND state_ts <= ?
            ORDER BY report_ts ASC
            """,
            (*RECHECK_STATUSES, now - interval),
        ).fetchall()
        return [dict(r) for r in rows]

    def near_deadline(self, now: float | None = None, hours: float = CLAIMABLE_HOURS, margin: float = 2.0) -> list[dict]:
        """Non-terminal, not-yet-escalated rows older than (hours - margin) since the report."""
        now = time.time() if now is None else now
        rows = self.conn.execute(
            """
            SELECT * FROM bridge_deposits
            WHERE status NOT IN ({})
              AND escalated = 0
              AND report_ts <= ?
            """.format(",".join("?" * len(TERMINAL_STATUSES))),
            (*sorted(TERMINAL_STATUSES), now - (hours - margin) * 3600),
        ).fetchall()
        return [dict(r) for r in rows]

    def mark_escalated(self, row_id: int) -> None:
        """Flag a row's deadline escalation alert as sent (alert-once)."""
        self.conn.execute("UPDATE bridge_deposits SET escalated = 1 WHERE id = ?", (row_id,))
        self.conn.commit()

    # ------------------------------------------------------------------
    # dispute lifecycle (bad rows only; rows with NULL dispute_status are never queued)
    # ------------------------------------------------------------------

    def open_disputes(self, dispute_status: str) -> list[dict]:
        """Bad rows in one dispute_status still eligible for recovery or retry."""
        rows = self.conn.execute(
            "SELECT * FROM bridge_deposits WHERE status = ? AND dispute_status = ? AND dispute_alerted = 0 ORDER BY id",
            (STATUS_BAD, dispute_status),
        ).fetchall()
        return [dict(r) for r in rows]

    def mark_dispute_pending(self, row_id: int) -> None:
        """Flag a failed dispute as queued again (before it is put on the queue)."""
        self.conn.execute("UPDATE bridge_deposits SET dispute_status = ? WHERE id = ?", (DISPUTE_PENDING, row_id))
        self.conn.commit()

    def record_dispute_submitted(self, row_id: int, dispute_tx: str) -> None:
        """Record an accepted broadcast (not proof the dispute is final)."""
        self.conn.execute(
            "UPDATE bridge_deposits SET dispute_status = ?, dispute_tx = ? WHERE id = ?",
            (DISPUTE_SUBMITTED, dispute_tx, row_id),
        )
        self.conn.commit()

    def record_dispute_failed(self, row_id: int) -> None:
        """Record a failed submission attempt."""
        self.conn.execute(
            "UPDATE bridge_deposits SET dispute_status = ?, dispute_attempts = dispute_attempts + 1 WHERE id = ?",
            (DISPUTE_FAILED, row_id),
        )
        self.conn.commit()

    def claim_dispute_alert(self, row_id: int, alert: tuple[str, dict] | None = None) -> bool:
        """Claim the manual-dispute alert once and optionally stage its payload atomically.

        The claim prevents the reconciler from enqueuing another automatic dispute. Delivery is
        handled separately by :func:`bridge_notifications.flush_bridge_alerts`, so a failed HTTP
        request leaves the staged alert pending for a later retry.
        """
        with self.conn:
            cur = self.conn.execute(
                "UPDATE bridge_deposits SET dispute_alerted = 1 WHERE id = ? AND dispute_alerted = 0", (row_id,)
            )
            if cur.rowcount > 0 and alert is not None:
                self._stage_alert(row_id, alert)
            return cur.rowcount > 0

    def record_existing_dispute(self, row_id: int, dispute_id: str, alert: tuple[str, dict] | None = None) -> None:
        """Record that a dispute already exists and stage its operator alert atomically.

        ``dispute_id`` is retained in ``last_error`` for audit. ``dispute_tx`` remains reserved
        for a transaction broadcast by this process. This status is distinct from ``submitted``
        because the monitor discovered an existing on-chain dispute and did not broadcast one.
        """
        with self.conn:
            self.conn.execute(
                "UPDATE bridge_deposits SET dispute_status = ?, last_error = ? WHERE id = ?",
                (DISPUTE_EXISTING, f"existing dispute: {dispute_id}", row_id),
            )
            if alert is not None:
                self._stage_alert(row_id, alert)

    def pending_alerts(self, row_id: int | None = None) -> list[dict]:
        """Return undelivered alert rows, optionally limited to one bridge row."""
        if row_id is None:
            rows = self.conn.execute("SELECT * FROM bridge_alerts WHERE delivered = 0 ORDER BY id").fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM bridge_alerts WHERE delivered = 0 AND bridge_id = ? ORDER BY id", (row_id,)
            ).fetchall()
        return [dict(row) for row in rows]

    def acknowledge_alert(self, alert_id: int, delivered_ts: float | None = None) -> bool:
        """Mark one staged alert delivered, returning True only for the first acknowledgement."""
        delivered_ts = time.time() if delivered_ts is None else delivered_ts
        with self.conn:
            cur = self.conn.execute(
                "UPDATE bridge_alerts SET delivered = 1, delivered_ts = ? WHERE id = ? AND delivered = 0",
                (delivered_ts, alert_id),
            )
            return cur.rowcount > 0

    def _stage_alert(self, row_id: int, alert: tuple[str, dict]) -> None:
        """Insert an alert payload inside the caller's transaction."""
        description, details = alert
        self.conn.execute(
            """
            INSERT INTO bridge_alerts (bridge_id, description, details_json, created_ts)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(bridge_id, description, details_json) DO NOTHING
            """,
            (row_id, description, json.dumps(details), time.time()),
        )


def _reported_text(reported_value: dict | None) -> str:
    """Return the stored form of the reported value: '' (not NULL) when absent so the UNIQUE key holds."""
    return json.dumps(reported_value) if reported_value is not None else ""


# Module-level singleton used by both the stream path and the reconciler task
_ledger: BridgeLedger | None = None


def get_bridge_ledger() -> BridgeLedger:
    """Process-wide ledger singleton at BRIDGE_LEDGER_PATH (default ./data/bridge_ledger.db)."""
    global _ledger
    if _ledger is None:
        _ledger = BridgeLedger()
        logger.info(f"Bridge ledger opened at {_ledger.path}")
    return _ledger


def reset_bridge_ledger_for_tests() -> None:
    """Drop the singleton (tests point BRIDGE_LEDGER_PATH at a tmp file)."""
    global _ledger
    if _ledger is not None:
        _ledger.close()
    _ledger = None
