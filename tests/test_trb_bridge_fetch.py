"""Tests for the hardened deposits() fetch (retry, sanity, finalized anchor) and the verdict helper."""

import asyncio
import time
from unittest.mock import AsyncMock, MagicMock, patch

import layer_values_monitor.evm_connections as ec
from layer_values_monitor.trb_bridge import (
    ZERO_ADDRESS,
    fetch_deposit,
    get_bridge_verdict,
    is_zero_struct,
    make_provider_builder,
)

import pytest

CONTRACT = "0x62733e63499a25E35844c91275d4c3bdb159D29d"
REAL = ("0x7660794ef8f978ea0922dc29b3b534d93e1fc94a", "tellor1abc", 1000, 50)  # fetch lowercases sender


def make_w3(call_side_effect):
    """Fake Web3 whose deposits(id).call() uses the given side_effect."""
    fn = MagicMock()
    fn.call.side_effect = call_side_effect
    w3 = MagicMock()
    w3.eth.contract.return_value.functions.deposits.return_value = fn
    return w3, fn


async def instant_sleep(_seconds):
    return None


@pytest.mark.asyncio
async def test_fetch_retries_then_succeeds():
    """First-attempt exception then success: retry works, backoff applied between attempts."""
    slept = []

    async def spy_sleep(seconds):
        slept.append(seconds)

    w3, fn = make_w3([Exception("connection reset"), (*REAL, 8015886)])
    deposit, kind = await fetch_deposit(lambda attempt: w3, CONTRACT, 9, max_attempts=3, sleep=spy_sleep, logger=MagicMock())
    assert kind == "ok"
    assert deposit == REAL
    assert fn.call.call_count == 2
    assert slept == [2.0]  # backoff between attempt 1 and 2


@pytest.mark.asyncio
async def test_fetch_zero_struct_is_not_a_trusted_value():
    """The all-zeros mapping default must return 'zero_struct', never a tuple (G4)."""
    w3, fn = make_w3([(ZERO_ADDRESS, "", 0, 0, 0)])
    deposit, kind = await fetch_deposit(lambda attempt: w3, CONTRACT, 9, sleep=instant_sleep, logger=MagicMock())
    assert deposit is None
    assert kind == "zero_struct"
    assert fn.call.call_count == 1  # sanity answer is definitive: no retry storm


def make_finalized_w3(deposit, finalized_ts, number=500):
    """Fake Web3 with a finalized block at finalized_ts; deposits().call returns `deposit`."""
    w3, fn = make_w3([deposit] * 10)
    w3.eth.get_block.return_value = {"timestamp": finalized_ts, "number": number}
    return w3, fn


@pytest.mark.asyncio
async def test_fetch_finalized_rejected_is_a_failed_attempt_without_fallback():
    """A provider that rejects the finalized tag fails the attempt; no un-anchored read is made."""
    w3, fn = make_w3([(*REAL, 8015886)])
    w3.eth.get_block.side_effect = Exception("unknown block tag: finalized")
    deposit, kind = await fetch_deposit(
        lambda attempt: w3, CONTRACT, 9, finalized_after=100.0, sleep=instant_sleep, logger=MagicMock()
    )
    assert (deposit, kind) == (None, "rpc_error")
    fn.call.assert_not_called()


@pytest.mark.asyncio
async def test_fetch_finalized_reads_at_block_number():
    w3, fn = make_finalized_w3((*REAL, 8015886), finalized_ts=200, number=777)
    deposit, kind = await fetch_deposit(
        lambda attempt: w3, CONTRACT, 9, finalized_after=100.0, sleep=instant_sleep, logger=MagicMock()
    )
    assert (deposit, kind) == (REAL, "ok")
    fn.call.assert_called_once_with(block_identifier=777)
    w3.eth.get_block.assert_called_once_with("finalized")


@pytest.mark.asyncio
async def test_fetch_finalized_too_old_is_not_final_and_never_reads():
    w3, fn = make_finalized_w3((*REAL, 8015886), finalized_ts=99)
    deposit, kind = await fetch_deposit(
        lambda attempt: w3, CONTRACT, 9, finalized_after=100.0, sleep=instant_sleep, logger=MagicMock()
    )
    assert (deposit, kind) == (None, "not_final")
    fn.call.assert_not_called()


@pytest.mark.asyncio
async def test_finalized_rotation_reaches_primary_after_stale_and_unsupported_backups(monkeypatch):
    """A finalized confirm read visits every configured endpoint, including the primary again."""
    nodes = {}
    for i in range(4):
        w3, _ = make_finalized_w3((ZERO_ADDRESS, "", 0, 0, 0), finalized_ts=2000 if i == 0 else 500)
        w3.eth.chain_id = 1
        w3.eth.block_number = 999
        nodes[f"https://node{i}.invalid"] = w3
    # One backup is reachable and on the right chain, but does not support the finalized tag.
    nodes["https://node2.invalid"].eth.get_block.side_effect = Exception("unknown block tag: finalized")

    monkeypatch.setenv("EVM_RPC_URLS_1", ",".join(nodes))
    monkeypatch.setattr(ec, "_web3_cache", {})
    with patch.object(ec, "Web3") as web:
        web.HTTPProvider.side_effect = lambda url, **kwargs: url
        web.side_effect = nodes.get
        verdict, trusted = await get_bridge_verdict(
            make_provider_builder(1),
            CONTRACT,
            7,
            {"amount": 5},
            report_ts=1000,
            confirm_delay_s=0,
            sleep=instant_sleep,
        )

    assert verdict == "bad"
    assert trusted["amount"] == 0
    assert nodes["https://node0.invalid"].eth.get_block.call_count == 1
    assert nodes["https://node1.invalid"].eth.get_block.call_count == 1
    assert nodes["https://node2.invalid"].eth.get_block.call_count == 1
    assert nodes["https://node3.invalid"].eth.get_block.call_count == 1


@pytest.mark.asyncio
async def test_fetch_non_int_timestamp_is_failed_attempt():
    w3, fn = make_finalized_w3((*REAL, 8015886), finalized_ts="200")
    deposit, kind = await fetch_deposit(
        lambda attempt: w3, CONTRACT, 9, finalized_after=100.0, sleep=instant_sleep, logger=MagicMock()
    )
    assert (deposit, kind) == (None, "rpc_error")
    fn.call.assert_not_called()


@pytest.mark.asyncio
async def test_fetch_first_attempt_offsets_builder_attempts():
    seen = []

    def builder(attempt):
        seen.append(attempt)
        return None

    await fetch_deposit(builder, CONTRACT, 9, first_attempt=1, sleep=instant_sleep, logger=MagicMock())
    assert seen == [1, 2, 3]


@pytest.mark.asyncio
async def test_fetch_all_attempts_fail_returns_rpc_error():
    """A dead provider across all attempts yields rpc_error with bounded backoff."""
    slept = []

    async def spy_sleep(seconds):
        slept.append(seconds)

    w3, fn = make_w3([Exception("down")] * 3)
    deposit, kind = await fetch_deposit(lambda attempt: w3, CONTRACT, 9, max_attempts=3, sleep=spy_sleep, logger=MagicMock())
    assert deposit is None
    assert kind == "rpc_error"
    assert fn.call.call_count == 3
    assert slept == [2.0, 6.0]


@pytest.mark.asyncio
async def test_fetch_provider_builder_none_counts_as_rpc_error():
    deposit, kind = await fetch_deposit(lambda attempt: None, CONTRACT, 9, sleep=instant_sleep, logger=MagicMock())
    assert (deposit, kind) == (None, "rpc_error")


@pytest.mark.asyncio
async def test_fetch_provider_builder_rotates_per_attempt():
    """provider_builder must be invoked with the attempt index so callers can fail over."""
    seen = []

    def builder(attempt):
        seen.append(attempt)
        if attempt == 0:
            raise Exception("dead primary")
        w3, _ = make_w3([(*REAL, 8015886)])
        return w3

    deposit, kind = await fetch_deposit(builder, CONTRACT, 9, sleep=instant_sleep, logger=MagicMock())
    assert kind == "ok"
    assert seen == [0, 1]


def test_is_zero_struct():
    assert is_zero_struct((ZERO_ADDRESS, "", 0, 0, 0)) is True
    assert is_zero_struct((ZERO_ADDRESS.upper(), "", 0, 0, 0)) is True  # mixed case accepted
    assert is_zero_struct((*REAL, 8015886)) is False
    assert is_zero_struct((ZERO_ADDRESS, "", 0, 0, 1)) is False  # blockNumber set = not default


class TestGetBridgeVerdict:
    """The shared read/confirm discipline: a zero-struct or mismatch needs a confirm read."""

    REPORTED = {"eth_address": REAL[0], "layer_address": REAL[1], "amount": REAL[2], "tip": REAL[3]}
    WRONG = {"eth_address": "0xbbb", "layer_address": "tellor1x", "amount": 55, "tip": 1}

    async def script_fetch(self, results):
        """Patch fetch_deposit with scripted (deposit, kind) results; returns (mock, slept)."""
        from layer_values_monitor.trb_bridge import get_bridge_verdict

        slept = []

        async def record_sleep(seconds):
            slept.append(seconds)

        fetch = AsyncMock(side_effect=results)
        with patch("layer_values_monitor.trb_bridge.fetch_deposit", new=fetch):
            verdict, trusted = await get_bridge_verdict(
                MagicMock(), CONTRACT, 9, self.REPORTED, confirm_delay_s=42, sleep=record_sleep, logger=MagicMock()
            )
        return verdict, trusted, fetch, slept

    @pytest.mark.asyncio
    async def test_match_verdict_ok_without_confirm_read(self):
        verdict, trusted, fetch, slept = await self.script_fetch([(REAL, "ok")])
        assert verdict == "ok"
        assert trusted == self.REPORTED
        assert fetch.await_count == 1
        assert slept == []  # no confirm needed

    @pytest.mark.asyncio
    async def test_mismatch_unconfirmed_by_confirm_read_is_ok(self):
        verdict, trusted, fetch, slept = await self._mismatch_then_match()
        assert verdict == "ok"
        assert fetch.await_count == 2
        assert slept == [42]

    async def _mismatch_then_match(self):
        from layer_values_monitor.trb_bridge import get_bridge_verdict

        slept = []

        async def record_sleep(seconds):
            slept.append(seconds)

        wrong = ("0xbbb", "tellor1x", 55, 1)
        fetch = AsyncMock(side_effect=[(wrong, "ok"), (REAL, "ok")])
        with patch("layer_values_monitor.trb_bridge.fetch_deposit", new=fetch):
            verdict, trusted = await get_bridge_verdict(
                MagicMock(), CONTRACT, 9, self.REPORTED, confirm_delay_s=42, sleep=record_sleep, logger=MagicMock()
            )
        return verdict, trusted, fetch, slept

    @pytest.mark.asyncio
    async def test_mismatch_confirmed_is_bad(self):
        from layer_values_monitor.trb_bridge import get_bridge_verdict

        wrong = ("0xbbb", "tellor1x", 55, 1)
        fetch = AsyncMock(side_effect=[(wrong, "ok"), (wrong, "ok")])
        slept = []

        async def record_sleep(seconds):
            slept.append(seconds)

        with patch("layer_values_monitor.trb_bridge.fetch_deposit", new=fetch):
            verdict, trusted = await get_bridge_verdict(
                MagicMock(), CONTRACT, 9, self.REPORTED, confirm_delay_s=42, sleep=record_sleep, logger=MagicMock()
            )
        assert verdict == "bad"
        assert trusted == {"eth_address": "0xbbb", "layer_address": "tellor1x", "amount": 55, "tip": 1}
        assert slept == [42]

    @pytest.mark.asyncio
    async def test_zero_struct_confirmed_is_bad(self):
        fetch = AsyncMock(side_effect=[(None, "zero_struct"), (None, "zero_struct")])
        slept = []

        async def record_sleep(seconds):
            slept.append(seconds)

        from layer_values_monitor.trb_bridge import get_bridge_verdict

        with patch("layer_values_monitor.trb_bridge.fetch_deposit", new=fetch):
            verdict, trusted = await get_bridge_verdict(
                MagicMock(), CONTRACT, 9, self.REPORTED, confirm_delay_s=42, sleep=record_sleep, logger=MagicMock()
            )
        assert verdict == "bad"
        assert trusted == {
            "eth_address": "0x" + "0" * 40,
            "layer_address": "",
            "amount": 0,
            "tip": 0,
        }
        assert slept == [42]

    @pytest.mark.asyncio
    async def test_first_read_rpc_error_is_unavailable_without_confirm_wait(self):
        verdict, trusted, _, slept = await self.script_fetch([(None, "rpc_error")])
        assert verdict == "unavailable"
        assert trusted is None
        assert slept == []

    @pytest.mark.asyncio
    async def test_confirm_read_rpc_error_is_unavailable(self):
        wrong = ("0xbbb", "tellor1x", 55, 1)
        fetch = AsyncMock(side_effect=[(wrong, "ok"), (None, "rpc_error")])
        from layer_values_monitor.trb_bridge import get_bridge_verdict

        async def record_sleep(seconds):
            return None

        with patch("layer_values_monitor.trb_bridge.fetch_deposit", new=fetch):
            verdict, trusted = await get_bridge_verdict(
                MagicMock(), CONTRACT, 9, self.REPORTED, confirm_delay_s=42, sleep=record_sleep, logger=MagicMock()
            )
        assert verdict == "unavailable"
        assert trusted is None

    @pytest.mark.asyncio
    async def test_confirm_false_mismatch_is_pending_without_waiting(self):
        from layer_values_monitor.trb_bridge import get_bridge_verdict

        slept = []

        async def record_sleep(seconds):
            slept.append(seconds)

        wrong = ("0xbbb", "tellor1x", 55, 1)
        fetch = AsyncMock(return_value=(wrong, "ok"))
        with patch("layer_values_monitor.trb_bridge.fetch_deposit", new=fetch):
            verdict, trusted = await get_bridge_verdict(
                MagicMock(),
                CONTRACT,
                9,
                self.REPORTED,
                confirm=False,
                confirm_delay_s=42,
                sleep=record_sleep,
                logger=MagicMock(),
            )
        assert verdict == "pending"
        assert trusted == {"eth_address": "0xbbb", "layer_address": "tellor1x", "amount": 55, "tip": 1}
        assert slept == []
        assert fetch.await_count == 1

    @pytest.mark.asyncio
    async def test_confirm_false_zero_struct_is_pending_without_waiting(self):
        from layer_values_monitor.trb_bridge import get_bridge_verdict, zero_trusted_value

        slept = []

        async def record_sleep(seconds):
            slept.append(seconds)

        fetch = AsyncMock(return_value=(None, "zero_struct"))
        with patch("layer_values_monitor.trb_bridge.fetch_deposit", new=fetch):
            verdict, trusted = await get_bridge_verdict(
                MagicMock(),
                CONTRACT,
                9,
                self.REPORTED,
                confirm=False,
                confirm_delay_s=42,
                sleep=record_sleep,
                logger=MagicMock(),
            )
        assert verdict == "pending"
        assert trusted == zero_trusted_value()
        assert slept == []


def test_get_confirm_delay_s(monkeypatch):
    from layer_values_monitor.trb_bridge import get_confirm_delay_s

    monkeypatch.delenv("BRIDGE_CONFIRM_SECONDS", raising=False)
    assert get_confirm_delay_s() == 60.0
    monkeypatch.setenv("BRIDGE_CONFIRM_SECONDS", "5")
    assert get_confirm_delay_s() == 5.0
    monkeypatch.setenv("BRIDGE_CONFIRM_SECONDS", "not-a-number")
    assert get_confirm_delay_s() == 60.0


class TestConfirmReadIsConclusive:
    """The confirm read needs finalized state no older than the report, not a second latest read."""

    REPORTED = {"eth_address": REAL[0], "layer_address": REAL[1], "amount": REAL[2], "tip": REAL[3]}
    REPORT_TS = 1000.0

    async def verdict(self, builder, report_ts=REPORT_TS):
        from layer_values_monitor.trb_bridge import get_bridge_verdict

        return await get_bridge_verdict(
            builder,
            CONTRACT,
            9,
            self.REPORTED,
            confirm_delay_s=0,
            report_ts=report_ts,
            sleep=instant_sleep,
            logger=MagicMock(),
        )

    @pytest.mark.asyncio
    async def test_stale_primary_fresh_backup_that_matches_is_ok(self):
        """Primary is stuck behind the deposit (zero struct, old finalized); backup is current."""
        stale, _ = make_finalized_w3((ZERO_ADDRESS, "", 0, 0, 0), finalized_ts=500)
        fresh, _ = make_finalized_w3((*REAL, 8015886), finalized_ts=2000)

        def builder(attempt):
            # first read at attempt 0 hits the primary; the confirm read starts at attempt 1
            return stale if attempt % 2 == 0 else fresh

        verdict, trusted = await self.verdict(builder)
        assert verdict == "ok"
        assert trusted == self.REPORTED

    @pytest.mark.asyncio
    async def test_single_stale_provider_stays_pending(self):
        stale, fn = make_finalized_w3((ZERO_ADDRESS, "", 0, 0, 0), finalized_ts=500)
        verdict, _ = await self.verdict(lambda attempt: stale)
        assert verdict == "pending"

    @pytest.mark.asyncio
    async def test_fresh_finalized_zero_struct_is_bad(self):
        fresh, _ = make_finalized_w3((ZERO_ADDRESS, "", 0, 0, 0), finalized_ts=2000)
        verdict, trusted = await self.verdict(lambda attempt: fresh)
        assert verdict == "bad"
        assert trusted["amount"] == 0

    @pytest.mark.asyncio
    async def test_missing_report_ts_uses_entry_time(self):
        """No report_ts: a finalized block older than 'now' is not conclusive."""
        fresh, _ = make_finalized_w3((ZERO_ADDRESS, "", 0, 0, 0), finalized_ts=int(time.time()) - 600)
        verdict, _ = await self.verdict(lambda attempt: fresh, report_ts=None)
        assert verdict == "pending"


@pytest.mark.asyncio
async def test_event_loop_keeps_running_during_slow_synchronous_read():
    """provider_builder/get_block/call are blocking HTTP; they must not freeze the loop."""
    ticks = 0

    async def ticker():
        nonlocal ticks
        while True:
            await asyncio.sleep(0.01)
            ticks += 1

    def slow_builder(attempt):
        time.sleep(0.3)
        w3, _ = make_w3([(*REAL, 8015886)])
        return w3

    task = asyncio.create_task(ticker())
    deposit, kind = await fetch_deposit(slow_builder, CONTRACT, 9, sleep=instant_sleep, logger=MagicMock())
    task.cancel()
    assert kind == "ok"
    assert ticks >= 10


@pytest.mark.parametrize("raw", ["-5", "nan", "inf", "-inf"])
def test_get_confirm_delay_s_rejects_negative_and_non_finite(monkeypatch, raw):
    from layer_values_monitor.trb_bridge import get_confirm_delay_s

    monkeypatch.setenv("BRIDGE_CONFIRM_SECONDS", raw)
    assert get_confirm_delay_s() == 60.0


@pytest.mark.asyncio
async def test_confirm_read_starts_at_a_different_provider():
    """The first read uses attempt 0; the confirm read must not begin with that same provider."""
    attempts = []
    zero = ("0x" + "0" * 40, "", 0, 0, 0)

    def builder(attempt):
        attempts.append(attempt)
        w3, _ = make_w3(lambda *a, **k: zero)
        w3.eth.get_block.return_value = {"number": 10, "timestamp": 2_000}
        return w3

    reported = {"eth_address": "0x" + "a" * 40, "layer_address": "tellor1x", "amount": 1, "tip": 0}
    verdict, _ = await get_bridge_verdict(
        builder, "0x" + "a" * 40, 7, reported, confirm_delay_s=0, report_ts=1_000, sleep=instant_sleep
    )

    assert verdict == "bad"
    assert attempts == [0, 1]


@pytest.mark.asyncio
async def test_rpc_error_logs_do_not_contain_the_api_key():
    """HTTP errors such as a 429 quote the full provider URL."""
    url = "https://mainnet.infura.io/v3/SECRETKEY"
    w3, _ = make_w3(RuntimeError(f"429 Client Error: Too Many Requests for url: {url}"))
    w3.provider.endpoint_uri = url
    logger = MagicMock()
    _, kind = await fetch_deposit(lambda attempt: w3, CONTRACT, 7, sleep=instant_sleep, logger=logger)

    assert kind == "rpc_error"
    assert "429" in str(logger.mock_calls)
    assert "SECRETKEY" not in str(logger.mock_calls)
