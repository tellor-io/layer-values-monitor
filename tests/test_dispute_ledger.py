"""process_disputes writes its result back to the bridge ledger row carried by the Msg."""

import asyncio
import base64
import json
from unittest.mock import AsyncMock, MagicMock, patch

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


async def run_processor(msgs, ledger_getter, tx_result=None, keyring_ok=True, pages=None, query_exit=0):
    """Feed msgs through process_disputes, then cancel it once the queue is drained."""
    q = asyncio.Queue()
    for m in msgs:
        q.put_nowait(m)
    calls = []

    async def fake_propose(**kwargs):
        calls.append(kwargs["reporter"])
        return tx_result

    def query(*cmd, **kwargs):
        assert cmd[:4] == ("bin", "query", "dispute", "disputes")
        assert cmd[cmd.index("--node") + 1] == "rpc"
        offset = int(cmd[cmd.index("--page-offset") + 1])
        page = pages[offset] if pages is not None else {"pagination": {}}
        proc = MagicMock(returncode=query_exit)
        proc.communicate = AsyncMock(return_value=(json.dumps(page).encode(), b""))
        return proc

    with (
        patch("layer_values_monitor.dispute.asyncio.create_subprocess_exec", new=AsyncMock(side_effect=query)),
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
    return Msg(reporter, "0x" + "ab" * 32, "42", "warning", "10loya", ledger_id=row_id)


def dispute_entry(dispute_id=7, reporter="r", meta_id="42", query_id="ab" * 32, category=1, status=3):
    return {
        "disputeId": str(dispute_id),
        "metadata": {
            "dispute_id": str(dispute_id),
            "dispute_category": category,
            "dispute_status": status,
            "initial_evidence": {"reporter": reporter, "query_id": query_id, "meta_id": meta_id},
        },
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "query_id,category",
    [
        ("AB" * 32, "DISPUTE_CATEGORY_WARNING"),
        (base64.b64encode(bytes.fromhex("ab" * 32)).decode(), 1),
        (base64.b64encode(b"ab" * 32).decode(), "1"),
    ],
)
async def test_existing_onchain_dispute_prevents_paid_round_even_on_later_page(ledger, query_id, category):
    pages = {
        0: {"pagination": {"next_key": "AAAAAAAAAAc="}, "disputes": [dispute_entry(6, meta_id="41")]},
        1: {"pagination": {}, "disputes": [dispute_entry(query_id=query_id, category=category)]},
    }
    calls = await run_processor([msg(ledger.row_id)], lambda: ledger, tx_result="UNEXPECTED", pages=pages)
    assert calls == []
    row = ledger.get_by_id(ledger.row_id)
    assert row["dispute_status"] == "existing"
    assert row["dispute_tx"] is None
    assert row["dispute_attempts"] == 0
    assert json.loads(ledger.pending_alerts()[0]["details_json"])["Dispute ID"] == "7"


@pytest.mark.asyncio
async def test_ambiguous_retry_finds_latest_dispute_round(ledger):
    await run_processor([msg(ledger.row_id)], lambda: ledger, tx_result=None)
    ledger.mark_dispute_pending(ledger.row_id)
    pages = {
        0: {"pagination": {"next_key": "more"}, "disputes": [dispute_entry(7)]},
        1: {"pagination": {}, "disputes": [dispute_entry(12, status=1)]},
    }
    calls = await run_processor([msg(ledger.row_id)], lambda: ledger, tx_result="UNEXPECTED", pages=pages)
    assert calls == []
    assert ledger.get_by_id(ledger.row_id)["dispute_attempts"] == 1
    assert json.loads(ledger.pending_alerts()[0]["details_json"])["Dispute ID"] == "12"


@pytest.mark.asyncio
async def test_unrelated_or_expired_unpaid_dispute_does_not_block_new_dispute(ledger):
    entries = [
        dispute_entry(1, reporter="other"),
        dispute_entry(2, category=2),
        dispute_entry(3, meta_id="41"),
        dispute_entry(4, query_id="cd" * 32),
        dispute_entry(5, status="DISPUTE_STATUS_FAILED"),
    ]
    pages = {0: {"pagination": {"next_key": None}, "disputes": entries}}
    calls = await run_processor([msg(ledger.row_id)], lambda: ledger, tx_result="TX", pages=pages)
    assert calls == ["r"]
    assert ledger.get_by_id(ledger.row_id)["dispute_status"] == "submitted"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "page",
    [
        {},
        {"pagination": {"next_key": "more"}},
        {"pagination": {"total": "2"}, "disputes": [dispute_entry(reporter="other")]},
        {"pagination": {}, "disputes": [{}]},
        {"pagination": {}, "disputes": [dispute_entry(query_id="broken")]},
    ],
)
async def test_inconclusive_dispute_query_blocks_broadcast_and_allows_retry(ledger, page):
    calls = await run_processor([msg(ledger.row_id)], lambda: ledger, tx_result="UNEXPECTED", pages={0: page})
    assert calls == []
    assert ledger.get_by_id(ledger.row_id)["dispute_status"] == "failed"


@pytest.mark.asyncio
async def test_cli_failure_cannot_be_mistaken_for_an_empty_dispute_list(ledger):
    calls = await run_processor([msg(ledger.row_id)], lambda: ledger, tx_result="UNEXPECTED", query_exit=1)
    assert calls == []
    row = ledger.get_by_id(ledger.row_id)
    assert (row["dispute_status"], row["dispute_attempts"]) == ("failed", 1)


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
