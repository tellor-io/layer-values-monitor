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
