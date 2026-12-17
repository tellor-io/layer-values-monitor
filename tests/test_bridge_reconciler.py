"""Tests for the Tier 2 bridge reconciler (retry-forever, verdict disputes, deadlines)."""

import asyncio
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from layer_values_monitor.bridge_ledger import (
    STATUS_BAD,
    STATUS_GOOD,
    STATUS_UNVERIFIED,
    BridgeLedger,
)
from layer_values_monitor.bridge_reconciler import (
    bridge_reconcile_loop,
    check_deadlines,
    run_reconcile_cycle,
)
from layer_values_monitor.custom_types import Metrics, Msg

import pytest

CONTRACT = "0x62733e63499a25E35844c91275d4c3bdb159D29d"
REPORTED = {"eth_address": "0xaaa", "layer_address": "tellor1x", "amount": 100, "tip": 1}
TRUSTED = {"eth_address": "0xaaa", "layer_address": "tellor1x", "amount": 100, "tip": 1}
WRONG = {"eth_address": "0xbbb", "layer_address": "tellor1x", "amount": 55, "tip": 1}


def fake_metrics(warning=1.0, alert=1.0):
    # LVM equality semantics: warning_threshold > 0 is the dispute gate; ==1.0 names the category
    return Metrics(
        metric="equality",
        alert_threshold=alert,
        warning_threshold=warning,
        minor_threshold=0.0,
        major_threshold=0.0,
        pause_threshold=0.0,
    )


@pytest.fixture
def ledger(tmp_path):
    led = BridgeLedger(str(tmp_path / "ledger.db"))
    yield led
    led.close()


def add_row(ledger, tx_hash="0xtx1", status=STATUS_UNVERIFIED, retries=0, report_ts=None, deposit_id=7):
    ledger.upsert_report(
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
    if retries:
        ledger.conn.execute("UPDATE bridge_deposits SET retries = ? WHERE tx_hash = ?", (retries, tx_hash))
        ledger.conn.commit()


def make_config_watcher(warning=1.0, alert=1.0, deprecated=False, no_metrics=False):
    metrics = None if no_metrics else fake_metrics(warning=warning, alert=alert)
    return SimpleNamespace(
        get_metrics_for_query=lambda query_id, query_type: metrics,
        is_deprecated_query_type=lambda query_type: deprecated,
    )


def patched(verdict_result):
    """Run-a-cycle patches: scripted verdict."""
    return (
        patch("layer_values_monitor.bridge_reconciler.make_provider_builder", return_value=MagicMock()),
        patch("layer_values_monitor.bridge_reconciler.get_bridge_verdict", new=AsyncMock(return_value=verdict_result)),
    )


async def run_cycle_with_verdict(ledger, q, verdict_result, warning=1.0, watcher=None):
    """Run one cycle with a scripted verdict. Returns the bridge_ledger_alert mock used."""
    ps = patched(verdict_result)
    with ps[0], ps[1], patch("layer_values_monitor.bridge_reconciler.bridge_ledger_alert") as alert:
        await run_reconcile_cycle(
            ledger, q, watcher or make_config_watcher(warning=warning), MagicMock(), interval=0, chain_id=11155111
        )
    return alert


class TestRecheckLogic:
    @pytest.mark.asyncio
    async def test_verdict_ok_marks_good_and_alerts_resolved(self, ledger):
        add_row(ledger, status=STATUS_UNVERIFIED, retries=3)
        q = asyncio.Queue()
        alert = await run_cycle_with_verdict(ledger, q, ("ok", TRUSTED))
        assert ledger.get("0xtx1")["status"] == STATUS_GOOD
        alert.assert_called_once()
        assert "RESOLVED" in alert.call_args.args[0]
        assert q.empty()

    @pytest.mark.asyncio
    async def test_verdict_bad_inside_window_disputes(self, ledger):
        add_row(ledger, report_ts=time.time() - 3600)  # well inside the 12h window
        q = asyncio.Queue()
        alert = await run_cycle_with_verdict(ledger, q, ("bad", WRONG))
        assert ledger.get("0xtx1")["status"] == STATUS_BAD
        msg = q.get_nowait()
        assert isinstance(msg, Msg)
        assert msg.category == "warning"
        assert msg.meta_id == "42"
        assert msg.query_id == "0xq"
        assert "DISPUTE QUEUED" in alert.call_args.args[0]

    @pytest.mark.asyncio
    async def test_verdict_bad_past_window_alerts_late_without_dispute(self, ledger):
        add_row(ledger, report_ts=time.time() - 13 * 3600)  # dispute window already closed
        q = asyncio.Queue()
        alert = await run_cycle_with_verdict(ledger, q, ("bad", WRONG))
        assert ledger.get("0xtx1")["status"] == STATUS_BAD
        assert q.empty()
        assert "LATE VERDICT" in alert.call_args.args[0]

    @pytest.mark.asyncio
    async def test_unavailable_stays_unverified_and_retries_forever(self, ledger):
        """No retry cap: a row on its 100th failed read is still retried, status unchanged."""
        add_row(ledger, status=STATUS_UNVERIFIED, retries=99)
        q = asyncio.Queue()
        alert = await run_cycle_with_verdict(ledger, q, ("unavailable", None))
        row = ledger.get("0xtx1")
        assert row["status"] == STATUS_UNVERIFIED
        assert row["retries"] == 100
        assert q.empty()
        alert.assert_not_called()  # the row was already alerted when recorded
        # still comes back next cycle
        due = ledger.due_for_recheck(now=time.time() + 3600, interval=600)
        assert [r["tx_hash"] for r in due] == ["0xtx1"]

    @pytest.mark.asyncio
    async def test_bad_with_disputes_disabled_still_marks_bad(self, ledger):
        """Threshold 0.0 (alert-only rollout): the verdict is recorded, nothing is queued."""
        add_row(ledger, report_ts=time.time() - 3600)
        q = asyncio.Queue()
        alert = await run_cycle_with_verdict(ledger, q, ("bad", WRONG), warning=0.0)
        assert ledger.get("0xtx1")["status"] == STATUS_BAD
        assert q.empty()
        # exactly one alert, with everything needed to dispute by hand
        alert.assert_called_once()
        description, details = alert.call_args.args
        assert "NO DISPUTE SENT" in description
        assert "disputes disabled by config" in details["Detail"]
        for key in ("Reporter", "Power", "Reported", "On-chain", "Meta ID"):
            assert key in details
        assert details["Meta ID"] == "42"
        assert details["On-chain"] == WRONG

    @pytest.mark.asyncio
    async def test_bad_alert_only_with_alerting_off_is_silent(self, ledger):
        add_row(ledger, report_ts=time.time() - 3600)
        alert = await run_cycle_with_verdict(
            ledger, asyncio.Queue(), ("bad", WRONG), watcher=make_config_watcher(warning=0.0, alert=0.0)
        )
        alert.assert_not_called()

    @pytest.mark.asyncio
    async def test_bad_without_config_alerts(self, ledger):
        add_row(ledger, report_ts=time.time() - 3600)
        q = asyncio.Queue()
        alert = await run_cycle_with_verdict(ledger, q, ("bad", WRONG), watcher=make_config_watcher(no_metrics=True))
        assert q.empty()
        alert.assert_called_once()
        assert "no config for the query type" in alert.call_args.args[1]["Detail"]

    @pytest.mark.asyncio
    async def test_deprecated_while_pending_is_not_disputed(self, ledger):
        add_row(ledger, report_ts=time.time() - 3600)
        q = asyncio.Queue()
        alert = await run_cycle_with_verdict(ledger, q, ("bad", WRONG), watcher=make_config_watcher(deprecated=True))
        assert ledger.get("0xtx1")["status"] == STATUS_BAD
        assert q.empty()
        alert.assert_called_once()
        assert "deprecated" in alert.call_args.args[1]["Detail"]

    @pytest.mark.asyncio
    async def test_pending_verdict_stays_unverified_without_retry_bump(self, ledger):
        add_row(ledger, retries=2)
        q = asyncio.Queue()
        alert = await run_cycle_with_verdict(ledger, q, ("pending", WRONG))
        row = ledger.get("0xtx1")
        assert row["status"] == STATUS_UNVERIFIED
        assert row["retries"] == 2
        assert row["last_error"] == "waiting for a finalized block newer than the report"
        assert q.empty()
        alert.assert_not_called()

    @pytest.mark.asyncio
    async def test_recheck_passes_report_ts_to_verdict(self, ledger):
        ts = time.time() - 3600
        add_row(ledger, report_ts=ts)
        ps = patched(("ok", TRUSTED))
        with ps[0], ps[1] as verdict, patch("layer_values_monitor.bridge_reconciler.bridge_ledger_alert"):
            await run_reconcile_cycle(ledger, asyncio.Queue(), make_config_watcher(), MagicMock(), interval=0, chain_id=1)
        assert verdict.call_args.kwargs["report_ts"] == ts

    @pytest.mark.asyncio
    async def test_good_and_bad_rows_are_not_rechecked(self, ledger):
        add_row(ledger, tx_hash="0xg", status=STATUS_GOOD)
        add_row(ledger, tx_hash="0xb", status=STATUS_BAD)
        q = asyncio.Queue()
        await run_cycle_with_verdict(ledger, q, ("ok", TRUSTED))
        assert ledger.get("0xg")["status"] == STATUS_GOOD
        assert ledger.get("0xb")["status"] == STATUS_BAD


class TestDeadlines:
    @pytest.mark.asyncio
    async def test_escalation_alerts_once_with_undisputable_wording(self, ledger):
        add_row(ledger, status=STATUS_UNVERIFIED, report_ts=time.time() - 10.5 * 3600)
        logger = MagicMock()
        with patch("layer_values_monitor.bridge_reconciler.bridge_ledger_alert") as alert:
            await check_deadlines(ledger, logger)
            await check_deadlines(ledger, logger)
        assert alert.call_count == 1
        assert "UNDISPUTABLE" in alert.call_args.args[0]
        assert "left" in alert.call_args.args[1]["Detail"]
        assert "no verdict yet" in alert.call_args.args[1]["Detail"]
        assert ledger.get("0xtx1")["escalated"] == 1

    @pytest.mark.asyncio
    async def test_escalation_does_not_repeat_after_restart(self, tmp_path):
        """escalated=1 lives in the SQLite row, not memory: a reopened ledger must not re-escalate."""
        path = str(tmp_path / "restart.db")
        led = BridgeLedger(path)
        add_row(led, report_ts=time.time() - 10.5 * 3600)
        with patch("layer_values_monitor.bridge_reconciler.bridge_ledger_alert") as alert:
            await check_deadlines(led, MagicMock())
        assert alert.call_count == 1
        led.close()

        led2 = BridgeLedger(path)
        with patch("layer_values_monitor.bridge_reconciler.bridge_ledger_alert") as alert2:
            await check_deadlines(led2, MagicMock())
        assert alert2.call_count == 0
        led2.close()

    @pytest.mark.asyncio
    async def test_terminal_rows_never_escalate(self, ledger):
        old = time.time() - 10.5 * 3600
        add_row(ledger, tx_hash="0xg", status=STATUS_GOOD, report_ts=old)
        add_row(ledger, tx_hash="0xb", status=STATUS_BAD, report_ts=old)
        with patch("layer_values_monitor.bridge_reconciler.bridge_ledger_alert") as alert:
            await check_deadlines(ledger, MagicMock())
        alert.assert_not_called()


class TestLoopStartup:
    @pytest.mark.asyncio
    async def test_first_cycle_runs_before_first_sleep(self, ledger):
        """Check-on-start rule: the loop cycles immediately, then sleeps between cycles."""
        calls = []

        async def fake_cycle(*args, **kwargs):
            calls.append("cycle")

        async def fake_sleep(seconds):
            calls.append("sleep")
            raise asyncio.CancelledError

        with (
            patch("layer_values_monitor.bridge_reconciler.run_reconcile_cycle", new=fake_cycle),
            patch("layer_values_monitor.bridge_reconciler.asyncio.sleep", new=fake_sleep),
        ):
            with pytest.raises(asyncio.CancelledError):
                await bridge_reconcile_loop(asyncio.Queue(), None, MagicMock(), ledger=ledger, interval=60)
        assert calls == ["cycle", "sleep"]

    @pytest.mark.asyncio
    async def test_ledger_open_failure_does_not_end_loop_and_alerts_once(self):
        sleeps = []

        async def fake_sleep(seconds):
            sleeps.append(seconds)
            if len(sleeps) >= 3:
                raise asyncio.CancelledError

        with (
            patch("layer_values_monitor.bridge_reconciler.get_bridge_ledger", side_effect=OSError("disk gone")) as opener,
            patch(
                "layer_values_monitor.bridge_reconciler.bridge_ledger_alert", side_effect=RuntimeError("discord down")
            ) as alert,
            patch("layer_values_monitor.bridge_reconciler.asyncio.sleep", new=fake_sleep),
        ):
            with pytest.raises(asyncio.CancelledError):
                await bridge_reconcile_loop(asyncio.Queue(), None, MagicMock(), interval=5)
        assert opener.call_count == 3  # retried every interval, loop survived the failing alert
        assert alert.call_count == 1

    @pytest.mark.asyncio
    async def test_bad_interval_env_does_not_kill_loop(self, ledger, monkeypatch):
        monkeypatch.setenv("BRIDGE_RECONCILE_INTERVAL", "2m")

        async def fake_sleep(seconds):
            assert seconds == 120  # default
            raise asyncio.CancelledError

        with (
            patch("layer_values_monitor.bridge_reconciler.run_reconcile_cycle", new=AsyncMock()),
            patch("layer_values_monitor.bridge_reconciler.asyncio.sleep", new=fake_sleep),
        ):
            with pytest.raises(asyncio.CancelledError):
                await bridge_reconcile_loop(asyncio.Queue(), None, MagicMock(), ledger=ledger)


def test_oversized_reported_value_still_fits_in_a_discord_message(monkeypatch):
    """Reporters control layer_address; padding it must not get the alert rejected by Discord."""
    from layer_values_monitor import discord

    sent = []
    monkeypatch.setattr(discord, "generic_alert", lambda msg, description=None: sent.append(msg))
    reported = {"eth_address": "0x" + "a" * 40, "layer_address": "x" * 50_000, "amount": 1, "tip": 0}
    discord.bridge_ledger_alert("bad", {"Tx Hash": "0xtx1", "Reported": reported, "On-chain": reported, "Meta ID": "42"})

    assert len(sent[0]) < 1500
    assert "0xtx1" in sent[0] and "42" in sent[0]
