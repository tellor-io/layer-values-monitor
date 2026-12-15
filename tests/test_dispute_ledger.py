"""process_disputes writes its result back to the bridge ledger row carried by the Msg."""

import asyncio
from unittest.mock import MagicMock, patch

from layer_values_monitor.bridge_ledger import STATUS_BAD, STATUS_UNVERIFIED, BridgeLedger
from layer_values_monitor.custom_types import Msg
from layer_values_monitor.dispute import process_disputes

import pytest


@pytest.fixture
def ledger(tmp_path):
    led = BridgeLedger(str(tmp_path / "ledger.db"))
    led.upsert_report("0xtx", "0xq", "TRBBridge", 7, {"amount": 1}, STATUS_UNVERIFIED, 1.0, reporter="r")
    row_id = led.get("0xtx")["id"]
    led.set_bad(row_id, "bad", now=2.0, dispute_pending=True)
    led.row_id = row_id
    yield led
    led.close()


@pytest.fixture(autouse=True)
def fast_sleep(monkeypatch):
    real_sleep = asyncio.sleep

    async def quick(delay, *args, **kwargs):
        await real_sleep(0)

    monkeypatch.setattr(asyncio, "sleep", quick)


async def run_processor(msgs, ledger_getter, tx_result=None, keyring_ok=True):
    """Feed msgs through process_disputes, then cancel it once the queue is drained."""
    q = asyncio.Queue()
    for m in msgs:
        q.put_nowait(m)
    calls = []

    async def fake_propose(**kwargs):
        calls.append(kwargs["reporter"])
        return tx_result

    with (
        patch("layer_values_monitor.dispute.validate_keyring_config", return_value=keyring_ok),
        patch("layer_values_monitor.dispute.propose_msg", new=fake_propose),
        patch("layer_values_monitor.dispute.get_bridge_ledger", side_effect=ledger_getter),
        patch("layer_values_monitor.discord.generic_alert"),
    ):
        task = asyncio.create_task(process_disputes(q, "bin", "key", "chain", "rpc", "kb", "dir", True, MagicMock()))
        for _ in range(30):
            await asyncio.sleep(0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    return calls


def msg(row_id, reporter="r"):
    return Msg(reporter, "0xq", "42", "warning", "10loya", ledger_id=row_id)


@pytest.mark.asyncio
async def test_success_records_submitted_with_tx(ledger):
    await run_processor([msg(ledger.row_id)], lambda: ledger, tx_result="TXHASH")
    row = ledger.get_by_id(ledger.row_id)
    assert (row["dispute_status"], row["dispute_tx"], row["dispute_attempts"]) == ("submitted", "TXHASH", 0)


@pytest.mark.asyncio
async def test_failure_records_failed_and_bumps_attempts(ledger):
    await run_processor([msg(ledger.row_id)], lambda: ledger, tx_result=None)
    row = ledger.get_by_id(ledger.row_id)
    assert (row["dispute_status"], row["dispute_attempts"], row["status"]) == ("failed", 1, STATUS_BAD)


@pytest.mark.asyncio
async def test_keyring_invalid_leaves_the_row_pending(ledger):
    await run_processor([msg(ledger.row_id)], lambda: ledger, tx_result="TXHASH", keyring_ok=False)
    assert ledger.get_by_id(ledger.row_id)["dispute_status"] == "pending"


@pytest.mark.asyncio
async def test_ledger_error_never_stops_the_processor(ledger):
    """A failing ledger on the first dispute must not keep the second one from being processed."""

    def broken():
        raise OSError("disk full")

    calls = await run_processor([msg(ledger.row_id), msg(ledger.row_id, "r2")], broken, tx_result="TX")
    assert calls == ["r", "r2"]


@pytest.mark.asyncio
async def test_disputes_without_ledger_id_are_unaffected(ledger):
    await run_processor([Msg("r", "0xq", "42", "warning", "10loya")], lambda: ledger, tx_result="TX")
    assert ledger.get_by_id(ledger.row_id)["dispute_status"] == "pending"
