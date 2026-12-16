"""Catch-up replay must emit the same frame shape the live websocket does."""

import asyncio
import base64
import hashlib
import json
import logging
from copy import deepcopy
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

from layer_values_monitor import catchup
from layer_values_monitor.catchup import HeightTracker, process_missed_blocks
from layer_values_monitor.monitor import raw_data_queue_handler

import pytest

LOG = logging.getLogger(__name__)


@pytest.fixture(autouse=True)
def fast_retries_and_no_discord(monkeypatch):
    """No real sleeps between fetch retries and no Discord traffic; the alert mock is returned."""
    monkeypatch.setattr(catchup, "FETCH_RETRY_DELAY_SECONDS", 0)
    alert = MagicMock()
    monkeypatch.setattr(catchup, "generic_alert", alert)
    return alert


@pytest.fixture
def tx_frame():
    """Captured live Tx frame carrying one new_report."""
    return json.loads(Path(__file__).with_name("test_messages.json").read_text())[1]["result"]


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest().upper()


def _with_reporter(tx_result: dict, reporter: str) -> dict:
    result = deepcopy(tx_result)
    for event in result["events"]:
        if event["type"] == "new_report":
            for attr in event["attributes"]:
                if attr["key"] == "reporter":
                    attr["value"] = reporter
    return result


def _patch_rpc(monkeypatch, results, txs):
    monkeypatch.setattr(catchup, "query_block_events", AsyncMock(return_value={"txs_results": results}))
    fetch_txs = AsyncMock(return_value=txs)
    monkeypatch.setattr(catchup, "query_block_txs", fetch_txs)
    return fetch_txs


async def _consume(raw_q: asyncio.Queue) -> list:
    batches: asyncio.Queue = asyncio.Queue()
    await raw_data_queue_handler(raw_q, batches, None, LOG, HeightTracker(), max_iterations=raw_q.qsize())
    reports = []
    while not batches.empty():
        for group in batches.get_nowait().values():
            reports.extend(group)
    return reports


@pytest.mark.asyncio
async def test_replayed_report_equals_live_report(tx_frame, monkeypatch):
    """Replay of a block (pseudo-tx first, two reporters) yields the live NewReport for the live tx."""
    tx = tx_frame["data"]["value"]["TxResult"]
    height = int(tx["height"])
    live_raw: asyncio.Queue = asyncio.Queue()
    live_raw.put_nowait({"result": tx_frame})
    [live] = await _consume(live_raw)

    other_tx = b"another-reporter-tx"
    # Index 0 is the injected vote-extension pseudo-tx: it has no events but is still index-aligned.
    results = [{"events": None}, tx["result"], _with_reporter(tx["result"], "tellor1other")]
    txs = [_b64(b"pseudo"), tx["tx"], _b64(other_tx)]
    _patch_rpc(monkeypatch, results, txs)

    replay_raw: asyncio.Queue = asyncio.Queue()
    await process_missed_blocks("test.invalid", height, height, replay_raw, LOG)
    replayed = await _consume(replay_raw)

    assert live in replayed
    assert live.tx_hash == _sha(base64.b64decode(tx["tx"]))
    other = next(r for r in replayed if r.reporter == "tellor1other")
    assert other.tx_hash == _sha(other_tx)
    assert len(replayed) == 2


@pytest.mark.asyncio
async def test_block_fetched_only_for_heights_with_new_report(tx_frame, monkeypatch):
    fetch_txs = _patch_rpc(monkeypatch, [{"events": [{"type": "transfer", "attributes": None}]}, None], [])
    q: asyncio.Queue = asyncio.Queue()
    await process_missed_blocks("test.invalid", 5, 6, q, LOG)
    fetch_txs.assert_not_awaited()
    assert q.empty()


@pytest.mark.asyncio
@pytest.mark.parametrize("txs", [None, []])
async def test_missing_block_or_hash_index_skips_with_warning(tx_frame, monkeypatch, txs):
    tx = tx_frame["data"]["value"]["TxResult"]
    _patch_rpc(monkeypatch, [tx["result"]], txs)
    logger = MagicMock(spec=logging.Logger)
    q: asyncio.Queue = asyncio.Queue()
    await process_missed_blocks("test.invalid", 937502, 937502, q, logger)
    assert q.empty(), "A report without a real tx hash must not be replayed"
    assert any("937502" in str(c) for c in logger.warning.call_args_list)


@pytest.mark.asyncio
async def test_null_txs_results_and_attributes_are_tolerated(monkeypatch):
    monkeypatch.setattr(catchup, "query_block_events", AsyncMock(return_value={"txs_results": None}))
    q: asyncio.Queue = asyncio.Queue()
    await process_missed_blocks("test.invalid", 1, 1, q, LOG)
    assert q.empty()

    _patch_rpc(monkeypatch, [{"events": [{"type": "new_report", "attributes": None}]}], [_b64(b"tx")])
    await process_missed_blocks("test.invalid", 1, 1, q, LOG)
    frame = q.get_nowait()
    assert frame["result"]["events"]["tx.hash"] == [_sha(b"tx")]
    assert frame["result"]["events"]["tx.height"] == ["1"]


@pytest.mark.asyncio
async def test_failed_height_is_retried_then_summarised_in_one_alert(monkeypatch, fast_retries_and_no_discord):
    """Heights whose block_results never arrive are retried, then reported once with all of them."""
    calls: list[int] = []

    async def fetch(uri, height, logger, session=None):
        calls.append(height)
        return None if height in (6, 8) else {"txs_results": []}

    monkeypatch.setattr(catchup, "query_block_events", fetch)
    logger = MagicMock(spec=logging.Logger)
    assert not await process_missed_blocks("test.invalid", 5, 9, asyncio.Queue(), logger)

    assert calls.count(6) == catchup.FETCH_RETRY_ATTEMPTS and calls.count(5) == 1
    alert = fast_retries_and_no_discord
    alert.assert_called_once()
    assert "6, 8" in alert.call_args.args[0]
    logger.error.assert_called_once()


@pytest.mark.asyncio
async def test_transient_fetch_failure_recovers_without_alert(monkeypatch, fast_retries_and_no_discord, tx_frame):
    tx = tx_frame["data"]["value"]["TxResult"]
    attempts = {"n": 0}

    async def flaky(uri, height, logger, session=None):
        attempts["n"] += 1
        return None if attempts["n"] == 1 else {"txs_results": [tx["result"]]}

    monkeypatch.setattr(catchup, "query_block_events", flaky)
    monkeypatch.setattr(catchup, "query_block_txs", AsyncMock(return_value=[tx["tx"]]))
    q: asyncio.Queue = asyncio.Queue()
    assert await process_missed_blocks("test.invalid", 7, 7, q, LOG)
    assert q.qsize() == 1
    fast_retries_and_no_discord.assert_not_called()


@pytest.mark.asyncio
async def test_alert_failure_does_not_break_catchup(monkeypatch, fast_retries_and_no_discord, tx_frame):
    tx = tx_frame["data"]["value"]["TxResult"]
    fast_retries_and_no_discord.side_effect = RuntimeError("discord down")

    async def fetch(uri, height, logger, session=None):
        return None if height == 1 else {"txs_results": [tx["result"]]}

    monkeypatch.setattr(catchup, "query_block_events", fetch)
    monkeypatch.setattr(catchup, "query_block_txs", AsyncMock(return_value=[tx["tx"]]))
    q: asyncio.Queue = asyncio.Queue()
    assert not await process_missed_blocks("test.invalid", 1, 2, q, LOG)
    assert q.qsize() == 1, "Height 2 must still be replayed after the alert failed"


def test_missed_range_includes_cursor_and_tip_and_respects_limit():
    tracker = HeightTracker(max_catchup_blocks=5)
    assert tracker.get_missed_range(10) is None, "First connection replays nothing"
    tracker.update(10)
    assert tracker.get_missed_range(10) == (10, 10)
    assert tracker.get_missed_range(13) == (10, 13)
    assert tracker.get_missed_range(30) == (26, 30)
    assert tracker.get_missed_range(9) is None
