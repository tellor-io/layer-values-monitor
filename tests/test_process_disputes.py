"""Bounded dispute retry and accurate FAILED alert behavior for process_disputes."""

import asyncio
import logging
from unittest.mock import AsyncMock, MagicMock, patch

from layer_values_monitor.custom_types import Msg
from layer_values_monitor.dispute import DISPUTE_MAX_ATTEMPTS, _requeue_dispute, process_disputes

import pytest

QID = "0x" + "q" * 64
_real_sleep = asyncio.sleep


def _msg() -> Msg:
    return Msg("reporter_x", QID, "42", "warning", "1000000loya")


def _kwargs(queue: asyncio.Queue) -> dict:
    return {
        "disputes_q": queue,
        "binary_path": "layerd",
        "key_name": "test-key",
        "chain_id": "chain-id",
        "rpc": "http://localhost:26657",
        "kb": "test",
        "kdir": "/kdir",
        "payfrom_bond": False,
        "logger": MagicMock(spec=logging.Logger),
    }


async def _wait_until(predicate, timeout: float = 5.0) -> None:
    """Poll with the real sleep so tests can run with asyncio.sleep neutralized."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        if loop.time() > deadline:
            raise AssertionError("condition not met within timeout")
        await _real_sleep(0.01)


@pytest.fixture
def fast_sleep(monkeypatch):
    """Make every asyncio.sleep instant so retry delays don't stall tests."""

    async def _instant(_delay: float) -> None:
        await _real_sleep(0)

    monkeypatch.setattr(asyncio, "sleep", _instant)


@pytest.fixture
def zero_retry_delays(monkeypatch):
    """Zero the requeue backoff: _requeue_dispute's sleep default binds at import, so
    patching asyncio.sleep cannot reach it - patch the delay values the code indexes."""
    monkeypatch.setattr("layer_values_monitor.dispute.DISPUTE_RETRY_DELAYS_S", (0.0, 0.0))


@pytest.mark.asyncio
async def test_successful_submission_alerts_once(fast_sleep):
    queue = asyncio.Queue()
    propose = AsyncMock(return_value=("HASH1", None))
    alert = MagicMock()
    with (
        patch("layer_values_monitor.dispute.validate_keyring_config", return_value=True),
        patch("layer_values_monitor.dispute.propose_msg", propose),
        patch("layer_values_monitor.discord.generic_alert", alert),
    ):
        task = asyncio.create_task(process_disputes(**_kwargs(queue)))
        try:
            await queue.put(_msg())
            await _wait_until(lambda: propose.await_count >= 1)
            await _wait_until(lambda: alert.call_count >= 1)
            await _real_sleep(0.05)
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    alert.assert_called_once()
    assert "HASH1" in alert.call_args.args[0]
    assert "DISPUTE SUBMITTED SUCCESSFULLY" in alert.call_args.kwargs["description"]
    assert queue.empty(), "a successful dispute must not be re-queued"


@pytest.mark.asyncio
async def test_transient_failure_is_requeued_and_succeeds(fast_sleep, zero_retry_delays):
    queue = asyncio.Queue()
    propose = AsyncMock(side_effect=[(None, "insufficient balance"), ("HASH2", None)])
    alert = MagicMock()
    with (
        patch("layer_values_monitor.dispute.validate_keyring_config", return_value=True),
        patch("layer_values_monitor.dispute.propose_msg", propose),
        patch("layer_values_monitor.discord.generic_alert", alert),
    ):
        task = asyncio.create_task(process_disputes(**_kwargs(queue)))
        try:
            await queue.put(_msg())
            await _wait_until(lambda: propose.await_count >= 2)
            await _wait_until(lambda: alert.call_count >= 1)
            await _real_sleep(0.05)
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    assert propose.await_count == 2, "the failed attempt must be re-queued and retried"
    alert.assert_called_once()
    assert "HASH2" in alert.call_args.args[0]
    assert queue.empty()


@pytest.mark.asyncio
async def test_persistent_failure_ends_in_one_alert_with_real_error(fast_sleep, zero_retry_delays):
    queue = asyncio.Queue()
    propose = AsyncMock(return_value=(None, "insufficient balance [cosmos/cosmos-sdk]"))
    alert = MagicMock()
    with (
        patch("layer_values_monitor.dispute.validate_keyring_config", return_value=True),
        patch("layer_values_monitor.dispute.propose_msg", propose),
        patch("layer_values_monitor.discord.generic_alert", alert),
    ):
        task = asyncio.create_task(process_disputes(**_kwargs(queue)))
        try:
            await queue.put(_msg())
            await _wait_until(lambda: propose.await_count >= DISPUTE_MAX_ATTEMPTS)
            await _wait_until(lambda: alert.call_count >= 1)
            await _real_sleep(0.05)
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    assert propose.await_count == DISPUTE_MAX_ATTEMPTS
    alert.assert_called_once()
    text = alert.call_args.args[0]
    assert "insufficient balance" in text, "the real chain error must reach the alert"
    assert f"**Attempts:** {DISPUTE_MAX_ATTEMPTS}" in text
    assert "DISPUTE SUBMISSION FAILED" in alert.call_args.kwargs["description"]
    assert queue.empty()


@pytest.mark.asyncio
async def test_requeue_dispute_waits_then_puts():
    queue = asyncio.Queue()
    delays: list[float] = []

    async def fake_sleep(delay: float) -> None:
        delays.append(delay)

    msg = _msg()
    await _requeue_dispute(queue, msg, 5.0, sleep=fake_sleep)

    assert delays == [5.0]
    assert queue.get_nowait() is msg
