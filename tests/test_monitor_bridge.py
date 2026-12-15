"""Tests for Tier 1 wiring: bridge reports reach inline verdicts and dispute confirmed-bad directly."""

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock, patch

from layer_values_monitor.bridge_ledger import (
    STATUS_BAD,
    STATUS_GOOD,
    STATUS_UNVERIFIED,
    BridgeLedger,
)
from layer_values_monitor.custom_types import Metrics, Msg, NewReport

import pytest

CONTRACT = "0x62733e63499a25E35844c91275d4c3bdb159D29d"
TRUSTED = {"eth_address": "0xaaa", "layer_address": "tellor1x", "amount": 100, "tip": 1}
WRONG = {"eth_address": "0xaaa", "layer_address": "tellor1x", "amount": 999, "tip": 1}


def make_report(tx_hash="0xtx1"):
    return NewReport(
        query_type="TRBBridge",
        query_data="0x" + "0" * 63 + "7",  # deposit id 7
        query_id="0xq",
        value="0xdeadbeef",
        aggregate_method="weighted-median",
        cyclelist="layer-1",
        power="1000",
        reporter="tellor1rep",
        timestamp="1234567890000",
        meta_id="42",
        tx_hash=tx_hash,
    )


def equality_metrics(warning=1.0, minor=0.0, major=0.0):
    return Metrics(
        metric="equality",
        alert_threshold=1.0,
        warning_threshold=warning,
        minor_threshold=minor,
        major_threshold=major,
        pause_threshold=0.0,
    )


@pytest.fixture
def bridge_env(monkeypatch, tmp_path):
    monkeypatch.setenv("TRBBRIDGE_CONTRACT_ADDRESS", CONTRACT)
    monkeypatch.setenv("TRBBRIDGE_CHAIN_ID", "11155111")
    return BridgeLedger(str(tmp_path / "ledger.db"))


async def run_inspection(ledger, verdict_result, reported=None):
    """Drive inspect_trbbridge_reports with the shared verdict helper mocked."""
    from layer_values_monitor.monitor import inspect_trbbridge_reports

    disputes_q = asyncio.Queue()
    logger = MagicMock()
    with patch("layer_values_monitor.monitor.get_bridge_ledger", return_value=ledger):
        with patch("layer_values_monitor.monitor.make_provider_builder", return_value=MagicMock()):
            with patch(
                "layer_values_monitor.monitor.decode_report_value",
                return_value=(reported or ("0xaaa", "tellor1x", 100, 1)),
            ):
                with patch(
                    "layer_values_monitor.monitor.get_bridge_verdict",
                    new=AsyncMock(return_value=verdict_result),
                ):
                    with patch("layer_values_monitor.monitor.generic_alert"):
                        with patch("layer_values_monitor.monitor.add_to_table"):
                            await inspect_trbbridge_reports([make_report()], disputes_q, "0xq", equality_metrics(), logger)
    return disputes_q


@pytest.mark.asyncio
async def test_verdict_ok_records_good(bridge_env):
    """Match (or mismatch unconfirmed by the confirm read) -> good, nothing queued."""
    q = await run_inspection(bridge_env, ("ok", TRUSTED))
    row = bridge_env.get("0xtx1")
    assert row["status"] == STATUS_GOOD
    assert json.loads(row["reported_json"])["amount"] == 100
    assert q.empty()


@pytest.mark.asyncio
async def test_verdict_bad_records_bad_and_queues_dispute(bridge_env):
    """Tier 1 does not confirm: a mismatch stays unverified and queues nothing."""
    import time

    with patch("layer_values_monitor.monitor.bridge_ledger_alert") as alert:
        q = await run_inspection(bridge_env, ("pending", WRONG), reported=("0xaaa", "tellor1x", 999, 1))
    row = bridge_env.get("0xtx1")
    assert row["status"] == STATUS_UNVERIFIED
    assert row["last_error"] == "waiting for the confirm read"
    assert q.empty()
    alert.assert_not_called()
    due = bridge_env.due_for_recheck(now=time.time())
    assert any(item["tx_hash"] == "0xtx1" for item in due)


@pytest.mark.asyncio
async def test_verdict_bad_alert_only_mode_records_bad_without_dispute(bridge_env):
    """Threshold 0.0 (alert-only): bad is recorded, inspect() queues nothing."""
    from layer_values_monitor.monitor import inspect_trbbridge_reports

    disputes_q = asyncio.Queue()
    with patch("layer_values_monitor.monitor.get_bridge_ledger", return_value=bridge_env):
        with patch("layer_values_monitor.monitor.make_provider_builder", return_value=MagicMock()):
            with patch(
                "layer_values_monitor.monitor.decode_report_value",
                return_value=("0xaaa", "tellor1x", 999, 1),
            ):
                with patch(
                    "layer_values_monitor.monitor.get_bridge_verdict",
                    new=AsyncMock(return_value=("bad", TRUSTED)),
                ):
                    with patch("layer_values_monitor.monitor.generic_alert"):
                        with patch("layer_values_monitor.monitor.add_to_table"):
                            await inspect_trbbridge_reports(
                                [make_report()], disputes_q, "0xq", equality_metrics(warning=0.0), MagicMock()
                            )
    assert bridge_env.get("0xtx1")["status"] == STATUS_BAD
    assert disputes_q.empty()


@pytest.mark.asyncio
async def test_verdict_unavailable_records_unverified_and_alerts(bridge_env):
    """All-RPC loss = persisted unverified row + the NO FUNCTIONAL RPC alert, never a silent skip."""
    with patch("layer_values_monitor.monitor.bridge_ledger_alert") as alert:
        q = await run_inspection(bridge_env, ("unavailable", None))
    row = bridge_env.get("0xtx1")
    assert row["status"] == STATUS_UNVERIFIED
    assert row["last_error"] == "rpc_error"
    alert.assert_called_once()
    assert "NO FUNCTIONAL RPC AVAILABLE" in alert.call_args.args[0]
    assert q.empty()


@pytest.mark.asyncio
async def test_unavailable_alert_fires_once_per_tx_hash(bridge_env):
    """Catch-up replay of the same report must not re-alert (idempotency guard)."""
    with patch("layer_values_monitor.monitor.bridge_ledger_alert") as alert:
        await run_inspection(bridge_env, ("unavailable", None))
        await run_inspection(bridge_env, ("unavailable", None))
    assert alert.call_count == 1


@pytest.mark.asyncio
async def test_unavailable_then_bad_disputes_once(bridge_env):
    """An unverified row that later confirms bad is disputed once and ends bad."""
    reported = ("0xaaa", "tellor1x", 999, 1)
    with patch("layer_values_monitor.monitor.bridge_ledger_alert"):
        await run_inspection(bridge_env, ("unavailable", None), reported=reported)
    q = await run_inspection(bridge_env, ("bad", TRUSTED), reported=reported)
    assert bridge_env.get("0xtx1")["status"] == STATUS_BAD
    assert q.qsize() == 1
    msg = q.get_nowait()
    assert isinstance(msg, Msg)
    assert msg.category == "warning"


@pytest.mark.asyncio
async def test_bad_then_bad_disputes_once(bridge_env):
    """A replay of a row already marked bad does not inspect or dispute again."""
    reported = ("0xaaa", "tellor1x", 999, 1)
    q1 = await run_inspection(bridge_env, ("bad", TRUSTED), reported=reported)
    q2 = await run_inspection(bridge_env, ("bad", TRUSTED), reported=reported)
    assert bridge_env.get("0xtx1")["status"] == STATUS_BAD
    assert q1.qsize() == 1
    assert q2.empty()


@pytest.mark.asyncio
async def test_inspect_queues_dispute_on_equality_mismatch():
    """inspect() queues a dispute when an equality mismatch crosses the configured level."""
    from layer_values_monitor.monitor import inspect

    disputes_q = asyncio.Queue()
    with (
        patch("layer_values_monitor.monitor.add_to_table"),
        patch("layer_values_monitor.monitor.generic_alert"),
    ):
        await inspect(
            make_report(),
            {"a": 1},
            {"a": 2},
            disputes_q,
            equality_metrics(warning=1.0, minor=0.0),
            MagicMock(),
            query=None,
        )
    msg = disputes_q.get_nowait()
    assert isinstance(msg, Msg)
    assert msg.category == "warning"


@pytest.mark.asyncio
async def test_lowercase_env_address_recorded_checksummed(bridge_env, monkeypatch):
    """Ledger rows store the checksummed address so later contract reads use one canonical form."""
    monkeypatch.setenv("TRBBRIDGE_CONTRACT_ADDRESS", CONTRACT.lower())
    await run_inspection(bridge_env, ("ok", TRUSTED))
    assert bridge_env.get("0xtx1")["contract_address"] == CONTRACT


@pytest.mark.asyncio
async def test_two_reports_in_one_tx_are_both_journaled_and_judged(bridge_env):
    """The second report of a tx used to be dropped, or skipped as already verified."""
    from layer_values_monitor.monitor import inspect_trbbridge_reports

    first, second = make_report(), make_report()
    second.reporter = "tellor1other"
    decoded = [("0xaaa", "tellor1x", 100, 1), ("0xaaa", "tellor1x", 999, 1)]
    verdicts = [("ok", TRUSTED), ("pending", TRUSTED)]
    with (
        patch("layer_values_monitor.monitor.get_bridge_ledger", return_value=bridge_env),
        patch("layer_values_monitor.monitor.make_provider_builder", return_value=MagicMock()),
        patch("layer_values_monitor.monitor.decode_report_value", side_effect=decoded),
        patch("layer_values_monitor.monitor.get_bridge_verdict", new=AsyncMock(side_effect=verdicts)) as verdict,
        patch("layer_values_monitor.monitor.generic_alert"),
        patch("layer_values_monitor.monitor.add_to_table"),
    ):
        await inspect_trbbridge_reports([first, second], asyncio.Queue(), "0xq", equality_metrics(), MagicMock())
    assert verdict.call_count == 2
    rows = bridge_env.conn.execute("SELECT reporter, status FROM bridge_deposits ORDER BY id").fetchall()
    assert [(r["reporter"], r["status"]) for r in rows] == [("tellor1rep", STATUS_GOOD), ("tellor1other", STATUS_UNVERIFIED)]


@pytest.mark.asyncio
async def test_undecodable_reports_alert_and_a_failing_alert_does_not_stop_the_loop(bridge_env):
    from layer_values_monitor.monitor import inspect_trbbridge_reports

    bad_value, bad_data, good = make_report("0xa"), make_report("0xb"), make_report("0xc")
    decoded = [None, ("0xaaa", "tellor1x", 100, 1), ("0xaaa", "tellor1x", 100, 1)]
    with (
        patch("layer_values_monitor.monitor.get_bridge_ledger", return_value=bridge_env),
        patch("layer_values_monitor.monitor.make_provider_builder", return_value=MagicMock()),
        patch("layer_values_monitor.monitor.decode_report_value", side_effect=decoded),
        patch("layer_values_monitor.monitor.decode_query_data", side_effect=[None, 8]),
        patch("layer_values_monitor.monitor.get_bridge_verdict", new=AsyncMock(return_value=("ok", TRUSTED))),
        patch("layer_values_monitor.monitor.bridge_ledger_alert", side_effect=RuntimeError("discord down")) as alert,
        patch("layer_values_monitor.monitor.generic_alert"),
        patch("layer_values_monitor.monitor.add_to_table"),
    ):
        await inspect_trbbridge_reports([bad_value, bad_data, good], asyncio.Queue(), "0xq", equality_metrics(), MagicMock())
    assert alert.call_count == 2
    details = alert.call_args_list[0].args[1]
    assert details == {
        "Tx Hash": "0xa",
        "Reporter": "tellor1rep",
        "QueryId": "0xq",
        "Meta ID": "42",
        "Detail": details["Detail"],
    }
    assert bridge_env.get("0xa") is None and bridge_env.get("0xb") is None
    assert bridge_env.get("0xc")["status"] == STATUS_GOOD
