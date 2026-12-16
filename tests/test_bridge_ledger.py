"""Tests for the bridge deposit ledger (SQLite journal)."""

import json
import sqlite3
import time

from layer_values_monitor.bridge_ledger import (
    DISPUTE_EXISTING,
    STATUS_BAD,
    STATUS_GOOD,
    STATUS_UNVERIFIED,
    TERMINAL_STATUSES,
    BridgeLedger,
)

import pytest

CONTRACT = "0x62733e63499a25E35844c91275d4c3bdb159D29d"
REPORTED = {"eth_address": "0xabc", "layer_address": "tellor1x", "amount": 100, "tip": 1}


@pytest.fixture
def ledger(tmp_path):
    led = BridgeLedger(str(tmp_path / "bridge_ledger.db"))
    yield led
    led.close()


def insert(ledger, tx_hash="0xtx1", status=STATUS_UNVERIFIED, report_ts=None, deposit_id=7):
    return ledger.upsert_report(
        tx_hash=tx_hash,
        query_id="0xq",
        query_type="TRBBridge",
        deposit_id=deposit_id,
        reported_value=REPORTED,
        status=status,
        report_ts=report_ts or time.time(),
        contract_address=CONTRACT,
        reporter="tellor1rep",
        power="1000",
        meta_id="42",
    )


class TestBridgeDeposits:
    def test_roundtrip_insert_and_get(self, ledger):
        assert insert(ledger) is True
        row = ledger.get("0xtx1")
        assert row["status"] == STATUS_UNVERIFIED
        assert row["deposit_id"] == 7
        assert row["meta_id"] == "42"
        import json

        assert json.loads(row["reported_json"]) == REPORTED

    def test_upsert_is_idempotent_by_tx_hash(self, ledger):
        """Catch-up replay of the same report must not reset an advanced status."""
        assert insert(ledger, status=STATUS_UNVERIFIED) is True
        ledger.set_status(ledger.get("0xtx1")["id"], STATUS_BAD)
        assert insert(ledger, status=STATUS_GOOD) is False
        assert ledger.get("0xtx1")["status"] == STATUS_BAD

    def test_set_status_transitions_and_retries(self, ledger):
        insert(ledger)
        row_id = ledger.get("0xtx1")["id"]
        ledger.set_status(row_id, STATUS_UNVERIFIED, error="rpc_error")
        row = ledger.get("0xtx1")
        assert row["status"] == STATUS_UNVERIFIED
        assert row["last_error"] == "rpc_error"
        assert row["retries"] == 0

        ledger.set_status(row_id, STATUS_UNVERIFIED, bump_retries=True)
        assert ledger.get("0xtx1")["retries"] == 1

    def test_due_for_recheck_only_unverified(self, ledger):
        insert(ledger, tx_hash="0xa", status=STATUS_UNVERIFIED)
        insert(ledger, tx_hash="0xb", status=STATUS_GOOD)
        insert(ledger, tx_hash="0xc", status=STATUS_BAD)

        now = time.time()
        # state_ts is 'now' → nothing due within the interval
        assert [r["tx_hash"] for r in ledger.due_for_recheck(now=now, interval=600)] == []

        # One hour later, only the unverified row is due — good/bad are the only terminals
        due = {r["tx_hash"] for r in ledger.due_for_recheck(now=now + 3600, interval=600)}
        assert due == {"0xa"}
        assert TERMINAL_STATUSES == {STATUS_GOOD, STATUS_BAD}

    def test_retry_forever_no_cap(self, ledger):
        """A row retried 100 times must still come back: no retry cap, no expiry."""
        insert(ledger, tx_hash="0xa", status=STATUS_UNVERIFIED, report_ts=time.time() - 30 * 86_400)
        ledger.conn.execute("UPDATE bridge_deposits SET retries = 100 WHERE tx_hash = '0xa'")
        ledger.conn.commit()
        due = ledger.due_for_recheck(now=time.time() + 3600, interval=600)
        assert [r["tx_hash"] for r in due] == ["0xa"]
        assert due[0]["retries"] == 100

    def test_near_deadline_and_escalation(self, ledger):
        old = time.time() - 10.5 * 3600  # past the 10h escalation point, before the 12h deadline
        insert(ledger, tx_hash="0xa", status=STATUS_UNVERIFIED, report_ts=old)
        insert(ledger, tx_hash="0b", status=STATUS_GOOD, report_ts=old)

        rows = ledger.near_deadline(now=time.time(), hours=12, margin=2)
        assert [r["tx_hash"] for r in rows] == ["0xa"]

        ledger.mark_escalated(ledger.get("0xa")["id"])
        assert ledger.near_deadline(now=time.time(), hours=12, margin=2) == []

    def test_persistence_across_reopen(self, tmp_path):
        path = str(tmp_path / "reopen.db")
        led = BridgeLedger(path)
        insert(led, tx_hash="0xpersist")
        led.set_status(led.get("0xpersist")["id"], STATUS_BAD)
        led.close()

        led2 = BridgeLedger(path)
        row = led2.get("0xpersist")
        assert row is not None
        assert row["status"] == STATUS_BAD
        led2.close()


OLD_DDL = """
CREATE TABLE bridge_deposits (
    tx_hash TEXT PRIMARY KEY, query_id TEXT NOT NULL, query_type TEXT NOT NULL, contract_address TEXT,
    deposit_id INTEGER, reported_json TEXT, status TEXT NOT NULL, state_ts REAL NOT NULL,
    report_ts REAL NOT NULL, retries INTEGER NOT NULL DEFAULT 0, last_error TEXT, reporter TEXT,
    power TEXT, meta_id TEXT, escalated INTEGER NOT NULL DEFAULT 0
);
"""


def make_old_db(path, rows=2):
    conn = sqlite3.connect(path)
    conn.executescript(OLD_DDL)
    for i in range(rows):
        conn.execute(
            "INSERT INTO bridge_deposits VALUES (?, '0xq', 'TRBBridge', ?, 7, ?, 'bad', 5, 9, 3, 'err', ?, '10', '42', 1)",
            (f"0xold{i}", CONTRACT, '{"amount": 1}' if i == 0 else None, "tellor1r" if i == 0 else None),
        )
    conn.commit()
    conn.close()


class TestRowIdentity:
    def test_two_reports_in_one_tx_are_both_journaled(self, ledger):
        """tx_hash alone used to drop the second report of a tx."""
        for reporter in ("tellor1a", "tellor1b"):
            assert ledger.upsert_report(
                tx_hash="0xsame", query_id="0xq", query_type="TRBBridge", deposit_id=7, reported_value=REPORTED,
                status=STATUS_UNVERIFIED, report_ts=1.0, reporter=reporter,
            )  # fmt: skip
        assert ledger.conn.execute("SELECT COUNT(*) FROM bridge_deposits").fetchone()[0] == 2
        assert ledger.find("0xsame", "0xq", "tellor1b", REPORTED)["reporter"] == "tellor1b"
        assert ledger.find("0xsame", "0xq", "tellor1c", REPORTED) is None

    def test_absent_key_parts_are_stored_empty_so_replays_stay_unique(self, ledger):
        for _ in range(2):
            ledger.upsert_report("0xt", "0xq", "TRBBridge", None, None, STATUS_UNVERIFIED, 1.0, reporter=None)
        row = ledger.get("0xt")
        assert (row["reporter"], row["reported_json"]) == ("", "")
        assert ledger.conn.execute("SELECT COUNT(*) FROM bridge_deposits").fetchone()[0] == 1


class TestRowIdMigration:
    def test_old_schema_rows_survive_with_all_columns(self, tmp_path):
        path = str(tmp_path / "old.db")
        make_old_db(path)
        led = BridgeLedger(path)
        rows = led.conn.execute("SELECT * FROM bridge_deposits ORDER BY id").fetchall()
        assert [r["tx_hash"] for r in rows] == ["0xold0", "0xold1"]
        assert [r["id"] for r in rows] == [1, 2]
        first, second = dict(rows[0]), dict(rows[1])
        assert (first["state_ts"], first["report_ts"], first["retries"], first["last_error"]) == (5.0, 9.0, 3, "err")
        assert (first["power"], first["meta_id"], first["escalated"], first["status"]) == ("10", "42", 1, "bad")
        assert first["reported_json"] == '{"amount": 1}' and first["reporter"] == "tellor1r"
        assert (second["reported_json"], second["reporter"]) == ("", "")  # NULL became ''
        assert first["dispute_status"] is None and first["dispute_attempts"] == 0  # migrated bad: never queued
        led.close()

    def test_migration_is_idempotent_on_reopen(self, tmp_path):
        path = str(tmp_path / "old.db")
        make_old_db(path)
        BridgeLedger(path).close()
        led = BridgeLedger(path)
        assert [r["id"] for r in led.conn.execute("SELECT id FROM bridge_deposits ORDER BY id")] == [1, 2]
        led.close()

    def test_failed_rebuild_rolls_back_and_leaves_the_old_table(self, tmp_path):
        """Interrupted/failed migration: old rows stay put in the old schema; a stray temp table is harmless."""
        path = str(tmp_path / "broken.db")
        conn = sqlite3.connect(path)
        # no query_type column: the copy into the new table violates NOT NULL and aborts the transaction
        conn.executescript(
            """
            CREATE TABLE bridge_deposits (tx_hash TEXT PRIMARY KEY, query_id TEXT NOT NULL, status TEXT NOT NULL,
                state_ts REAL NOT NULL, report_ts REAL NOT NULL);
            INSERT INTO bridge_deposits VALUES ('0xk', '0xq', 'good', 1, 1);
            CREATE TABLE bridge_deposits_new (junk INTEGER);
            """
        )
        conn.commit()
        conn.close()
        with pytest.raises(sqlite3.IntegrityError):
            BridgeLedger(path)
        conn = sqlite3.connect(path)
        assert [r[0] for r in conn.execute("SELECT tx_hash FROM bridge_deposits")] == ["0xk"]
        assert "id" not in [r[1] for r in conn.execute("PRAGMA table_info(bridge_deposits)")]
        conn.close()


class TestDisputeColumns:
    def test_set_bad_writes_verdict_and_pending_in_one_update(self, ledger):
        insert(ledger)
        row_id = ledger.get("0xtx1")["id"]
        ledger.set_bad(row_id, "why", now=123.0, dispute_pending=True)
        row = ledger.get_by_id(row_id)
        assert (row["status"], row["dispute_status"], row["verdict_ts"]) == (STATUS_BAD, "pending", 123.0)

    def test_outcomes_and_alert_once(self, ledger):
        insert(ledger)
        row_id = ledger.get("0xtx1")["id"]
        ledger.record_dispute_failed(row_id)
        assert ledger.get_by_id(row_id)["dispute_attempts"] == 1
        ledger.record_dispute_submitted(row_id, "ABC")
        row = ledger.get_by_id(row_id)
        assert (row["dispute_status"], row["dispute_tx"]) == ("submitted", "ABC")
        assert ledger.claim_dispute_alert(row_id) is True
        assert ledger.claim_dispute_alert(row_id) is False

    def test_set_bad_stages_alert_payload_atomically(self, ledger):
        insert(ledger)
        row_id = ledger.get("0xtx1")["id"]
        ledger.set_bad(row_id, "why", now=123.0, dispute_pending=False, alert=("BAD", {"Tx": "0xtx1"}))
        pending = ledger.pending_alerts()
        assert len(pending) == 1
        assert pending[0]["description"] == "BAD"
        assert json.loads(pending[0]["details_json"]) == {"Tx": "0xtx1"}

        path = ledger.path
        ledger.close()
        reopened = BridgeLedger(path)
        try:
            assert len(reopened.pending_alerts()) == 1
            assert reopened.get_by_id(row_id)["status"] == STATUS_BAD
        finally:
            reopened.close()

    def test_set_bad_rolls_back_verdict_when_alert_payload_is_invalid(self, ledger):
        insert(ledger)
        row_id = ledger.get("0xtx1")["id"]
        with pytest.raises(TypeError):
            ledger.set_bad(row_id, "why", now=123.0, dispute_pending=False, alert=("BAD", {"bad": object()}))
        assert ledger.get_by_id(row_id)["status"] == STATUS_UNVERIFIED
        assert ledger.pending_alerts() == []

    def test_claim_manual_alert_stages_once(self, ledger):
        insert(ledger)
        row_id = ledger.get("0xtx1")["id"]
        alert = ("MANUAL", {"Tx": "0xtx1"})
        assert ledger.claim_dispute_alert(row_id, alert=alert) is True
        assert ledger.claim_dispute_alert(row_id, alert=alert) is False
        assert ledger.get_by_id(row_id)["dispute_alerted"] == 1
        assert len(ledger.pending_alerts()) == 1

    def test_record_existing_dispute_stages_alert_and_preserves_attempts(self, ledger):
        insert(ledger)
        row_id = ledger.get("0xtx1")["id"]
        ledger.record_dispute_failed(row_id)
        ledger.record_existing_dispute(row_id, "existing-123", alert=("EXISTING", {"Tx": "0xtx1"}))
        row = ledger.get_by_id(row_id)
        assert (row["dispute_status"], row["dispute_tx"], row["last_error"], row["dispute_attempts"]) == (
            DISPUTE_EXISTING,
            None,
            "existing dispute: existing-123",
            1,
        )
        assert len(ledger.pending_alerts()) == 1


class TestStatusMigration:
    """One-time migration of the pre-three-status vocabulary, run on every ledger open."""

    @pytest.mark.parametrize(
        "old_status,new_status",
        [
            ("verified_ok", "good"),
            ("resolved_lag", "good"),
            ("disputed", "bad"),
            ("unverifiable", "unverified"),
            ("expired_unresolved", "unverified"),
        ],
    )
    def test_old_statuses_map_on_reopen(self, tmp_path, old_status, new_status):
        path = str(tmp_path / f"mig_{old_status}.db")
        led = BridgeLedger(path)
        insert(led, tx_hash="0xmig")
        # simulate a row written by pre-migration code
        led.conn.execute("UPDATE bridge_deposits SET status = ? WHERE tx_hash = '0xmig'", (old_status,))
        led.conn.commit()
        led.close()

        led2 = BridgeLedger(path)
        assert led2.get("0xmig")["status"] == new_status
        led2.close()

    def test_migration_is_idempotent(self, tmp_path):
        path = str(tmp_path / "mig2.db")
        led = BridgeLedger(path)
        insert(led, tx_hash="0xmig", status=STATUS_GOOD)
        insert(led, tx_hash="0x2", status=STATUS_UNVERIFIED)
        led.close()

        BridgeLedger(path).close()
        led3 = BridgeLedger(path)  # reopens must leave new statuses untouched
        assert led3.get("0xmig")["status"] == "good"
        assert led3.get("0x2")["status"] == "unverified"
        led3.close()

    def test_stranded_unverifiable_resumes_retrying(self, tmp_path):
        """The original complaint: rows stranded in unverifiable must re-enter the retry loop."""
        path = str(tmp_path / "mig3.db")
        led = BridgeLedger(path)
        insert(led, tx_hash="0xstranded", status=STATUS_UNVERIFIED)
        led.conn.execute("UPDATE bridge_deposits SET status = 'unverifiable' WHERE tx_hash = '0xstranded'")
        led.conn.commit()
        led.close()

        led2 = BridgeLedger(path)
        due = led2.due_for_recheck(now=time.time() + 3600, interval=600)
        assert [r["tx_hash"] for r in due] == ["0xstranded"]
        led2.close()


class TestLegacySideTablesDropped:
    """Opening an older ledger drops the sweep tables and keeps the report rows."""

    def test_eth_deposits_and_meta_removed(self, tmp_path):
        path = str(tmp_path / "old.db")
        conn = sqlite3.connect(path)
        conn.executescript(
            """
            CREATE TABLE bridge_deposits (
                tx_hash TEXT PRIMARY KEY,
                query_id TEXT NOT NULL,
                query_type TEXT NOT NULL,
                contract_address TEXT,
                deposit_id INTEGER,
                reported_json TEXT,
                status TEXT NOT NULL,
                state_ts REAL NOT NULL,
                report_ts REAL NOT NULL,
                retries INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                reporter TEXT,
                power TEXT,
                meta_id TEXT,
                escalated INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE eth_deposits (
                contract_address TEXT NOT NULL,
                deposit_id INTEGER NOT NULL,
                first_seen_ts REAL NOT NULL,
                PRIMARY KEY (contract_address, deposit_id)
            );
            CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
            """
        )
        conn.execute(
            """
            INSERT INTO bridge_deposits
                (tx_hash, query_id, query_type, status, state_ts, report_ts)
            VALUES ('0xkeep', '0xq', 'TRBBridge', 'good', 1, 1)
            """
        )
        conn.execute(
            "INSERT INTO eth_deposits (contract_address, deposit_id, first_seen_ts) VALUES (?, ?, ?)",
            (CONTRACT, 7, 1.0),
        )
        conn.execute("INSERT INTO meta (key, value) VALUES ('deposit_floor_abc', '1')")
        conn.commit()
        conn.close()

        led = BridgeLedger(path)
        tables = {r[0] for r in led.conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert "eth_deposits" not in tables
        assert "meta" not in tables
        assert led.get("0xkeep")["status"] == "good"
        led.close()


def test_migration_maps_mismatch_pending_to_unverified(tmp_path):
    path = str(tmp_path / "old.db")
    led = BridgeLedger(path)
    insert(led, status="mismatch_pending", report_ts=time.time() - 100)
    led.conn.execute("UPDATE bridge_deposits SET state_ts = 0")
    led.conn.commit()
    led.close()
    reopened = BridgeLedger(path)
    try:
        assert reopened.get("0xtx1")["status"] == STATUS_UNVERIFIED
        assert [r["tx_hash"] for r in reopened.due_for_recheck()] == ["0xtx1"]
    finally:
        reopened.close()


@pytest.mark.parametrize("raw", [None, "", "  ", "2m", "nan", "inf", "0", "-5"])
def test_reconcile_interval_bad_values_fall_back(monkeypatch, raw):
    from layer_values_monitor.bridge_ledger import DEFAULT_RECONCILE_INTERVAL, get_reconcile_interval

    if raw is None:
        monkeypatch.delenv("BRIDGE_RECONCILE_INTERVAL", raising=False)
    else:
        monkeypatch.setenv("BRIDGE_RECONCILE_INTERVAL", raw)
    assert get_reconcile_interval() == DEFAULT_RECONCILE_INTERVAL


def test_reconcile_interval_valid_value(monkeypatch):
    from layer_values_monitor.bridge_ledger import get_reconcile_interval

    monkeypatch.setenv("BRIDGE_RECONCILE_INTERVAL", "30")
    assert get_reconcile_interval() == 30.0
