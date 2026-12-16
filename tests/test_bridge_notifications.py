"""Tests for durable bridge alert delivery."""

from types import SimpleNamespace
from unittest.mock import MagicMock

from layer_values_monitor.bridge_ledger import STATUS_UNVERIFIED, BridgeLedger
from layer_values_monitor.bridge_notifications import flush_bridge_alerts
from layer_values_monitor.discord import bridge_ledger_alert, send_discord_msg

import pytest


def _ledger_row(ledger, tx_hash):
    ledger.upsert_report(
        tx_hash=tx_hash,
        query_id="0xq",
        query_type="TRBBridge",
        deposit_id=7,
        reported_value={"amount": 1},
        status=STATUS_UNVERIFIED,
        report_ts=1.0,
        reporter="reporter",
    )
    return ledger.get(tx_hash)["id"]


@pytest.fixture
def ledger(tmp_path):
    value = BridgeLedger(str(tmp_path / "ledger.db"))
    yield value
    value.close()


@pytest.mark.asyncio
async def test_flush_acknowledges_success_and_retries_failures(ledger):
    first = _ledger_row(ledger, "0x1")
    second = _ledger_row(ledger, "0x2")
    ledger.set_bad(first, "bad", 2.0, dispute_pending=False, alert=("FIRST", {"id": first}))
    ledger.set_bad(second, "bad", 2.0, dispute_pending=False, alert=("SECOND", {"id": second}))
    send = MagicMock(side_effect=[ConnectionError("webhook down"), None, None])
    logger = MagicMock()

    await flush_bridge_alerts(ledger, send, logger)
    pending = ledger.pending_alerts()
    assert [row["description"] for row in pending] == ["FIRST"]
    assert send.call_count == 2

    await flush_bridge_alerts(ledger, send, logger)
    assert ledger.pending_alerts() == []


@pytest.mark.asyncio
async def test_flush_can_limit_to_one_row(ledger):
    first = _ledger_row(ledger, "0x1")
    second = _ledger_row(ledger, "0x2")
    ledger.set_bad(first, "bad", 2.0, dispute_pending=False, alert=("FIRST", {"id": first}))
    ledger.set_bad(second, "bad", 2.0, dispute_pending=False, alert=("SECOND", {"id": second}))
    send = MagicMock()

    await flush_bridge_alerts(ledger, send, MagicMock(), row_id=second)
    assert [row["description"] for row in ledger.pending_alerts()] == ["FIRST"]
    assert send.call_args.args == ("SECOND", {"id": second})


def test_discord_primary_http_failure_is_not_reported_as_success(monkeypatch):
    primary = SimpleNamespace(post=lambda **kwargs: SimpleNamespace(status_code=503))
    monkeypatch.setattr("layer_values_monitor.discord.get_alert_bot_1", lambda: primary)
    with pytest.raises(RuntimeError, match="HTTP 503"):
        send_discord_msg("payload", description="alert")


@pytest.mark.asyncio
async def test_rate_limited_alert_retries_until_primary_accepts(ledger, monkeypatch):
    row_id = _ledger_row(ledger, "0x1")
    ledger.set_bad(row_id, "bad", 2.0, dispute_pending=False, alert=("BAD", {"Meta ID": 42}))
    primary = MagicMock()
    primary.post.side_effect = [SimpleNamespace(status_code=429), SimpleNamespace(status_code=204)]
    monkeypatch.setattr("layer_values_monitor.discord.get_alert_bot_1", lambda: primary)
    for number in (2, 3):
        monkeypatch.setattr(f"layer_values_monitor.discord.get_alert_bot_{number}", MagicMock(side_effect=ConnectionError))

    await flush_bridge_alerts(ledger, bridge_ledger_alert, MagicMock())
    assert len(ledger.pending_alerts()) == 1
    await flush_bridge_alerts(ledger, bridge_ledger_alert, MagicMock())
    assert not ledger.pending_alerts()
    assert primary.post.call_count == 2
    assert primary.post.call_args_list[0] == primary.post.call_args_list[1]
