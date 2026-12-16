import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

from layer_values_monitor.bridge_ledger import BridgeLedger
from layer_values_monitor.catchup import HeightTracker
from layer_values_monitor.monitor import BATCH_TIMEOUT_SECONDS, new_reports_queue_handler, raw_data_queue_handler

import pytest


def _report_event(height: int, query_id: str, value: str, reporter: str, tx_hash: str) -> dict:
    """Build a minimal new_report websocket payload."""
    return {
        "result": {
            "events": {
                "tx.height": [str(height)],
                "new_report.query_type": ["SpotPrice"],
                "new_report.query_data": ["0x..."],
                "new_report.query_id": [query_id],
                "new_report.value": [value],
                "new_report.aggregate_method": ["median"],
                "new_report.cyclelist": ["cycle1"],
                "new_report.reporter_power": ["1000"],
                "new_report.reporter": [reporter],
                "new_report.timestamp": ["1625097600000"],
                "new_report.meta_id": ["meta"],
                "tx.hash": [tx_hash],
            }
        }
    }


@pytest.fixture
def mock_logger():
    """Create a mock logger for testing."""
    logger = MagicMock()
    logger.info = MagicMock()
    logger.warning = MagicMock()
    logger.error = MagicMock()
    logger.debug = MagicMock()
    return logger


@pytest.mark.asyncio
async def test_raw_data_queue_handler_basic_flow(mock_logger):
    """Test the basic processing flow.

    Each collection should contain only reports from one height.
    """
    raw_data_q = asyncio.Queue()
    new_reports_q = asyncio.Queue()

    # height 100, data1
    sample_data_1 = {
        "result": {
            "events": {
                "tx.height": ["100"],
                "new_report.query_type": ["SpotPrice"],
                "new_report.query_data": ["0x..."],
                "new_report.query_id": ["query_id_1"],
                "new_report.value": ["0x123"],
                "new_report.aggregate_method": ["median"],
                "new_report.cyclelist": ["cycle1"],
                "new_report.reporter_power": ["1000"],
                "new_report.reporter": ["reporter1"],
                "new_report.timestamp": ["1625097600000"],
                "new_report.meta_id": ["meta1"],
                "tx.hash": ["hash1"],
            }
        }
    }

    # height 100, data2
    sample_data_2 = {
        "result": {
            "events": {
                "tx.height": ["100"],
                "new_report.query_type": ["SpotPrice"],
                "new_report.query_data": ["0x..."],
                "new_report.query_id": ["query_id_2"],
                "new_report.value": ["0x456"],
                "new_report.aggregate_method": ["median"],
                "new_report.cyclelist": ["cycle1"],
                "new_report.reporter_power": ["2000"],
                "new_report.reporter": ["reporter2"],
                "new_report.timestamp": ["1625097600001"],
                "new_report.meta_id": ["meta2"],
                "tx.hash": ["hash2"],
            }
        }
    }

    # height 101, data1
    sample_data_3 = {
        "result": {
            "events": {
                "tx.height": ["101"],
                "new_report.query_type": ["SpotPrice"],
                "new_report.query_data": ["0x..."],
                "new_report.query_id": ["query_id_1"],
                "new_report.value": ["0x789"],
                "new_report.aggregate_method": ["median"],
                "new_report.cyclelist": ["cycle2"],
                "new_report.reporter_power": ["3000"],
                "new_report.reporter": ["reporter3"],
                "new_report.timestamp": ["1625097600002"],
                "new_report.meta_id": ["meta3"],
                "tx.hash": ["hash3"],
            }
        }
    }

    # height 102, data3
    sample_data_4 = {
        "result": {
            "events": {
                "tx.height": ["102"],
                "new_report.query_data": ["0x..."],
                "new_report.query_id": ["query_id_3"],
                "new_report.query_type": ["SpotPrice"],
                "new_report.value": ["0x789"],
                "new_report.aggregate_method": ["median"],
                "new_report.cyclelist": ["cycle2"],
                "new_report.reporter_power": ["3000"],
                "new_report.reporter": ["reporter3"],
                "new_report.timestamp": ["1625097600002"],
                "new_report.meta_id": ["meta3"],
                "tx.hash": ["hash3"],
            }
        }
    }

    sample_data_5 = {"result": None}
    sample_data_6 = {"result": {"no_events": True}}

    for data in [sample_data_1, sample_data_2, sample_data_3, sample_data_4, sample_data_5, sample_data_6]:
        await raw_data_q.put(data)

    height_tracker = HeightTracker()
    await raw_data_queue_handler(raw_data_q, new_reports_q, None, mock_logger, height_tracker, max_iterations=6)

    # Should have 3 collections: height 100, height 101, height 102
    assert new_reports_q.qsize() == 3

    # First collection: height 100 with BOTH query_id_1 and query_id_2
    first_collection = await new_reports_q.get()
    assert len(first_collection) == 2, "height 100 should have 2 query IDs"
    assert "query_id_1" in first_collection
    assert "query_id_2" in first_collection

    # Verify both reports are from height 100
    assert first_collection["query_id_1"][0].value == "0x123"
    assert first_collection["query_id_2"][0].value == "0x456"

    # Second collection: height 101 with only query_id_1
    second_collection = await new_reports_q.get()
    assert len(second_collection) == 1, "height 101 should have 1 query ID"
    assert "query_id_1" in second_collection
    assert "query_id_2" not in second_collection, "query_id_2 should NOT be in height 101 collection"

    # Verify report is from height 101
    assert second_collection["query_id_1"][0].value == "0x789"
    assert second_collection["query_id_1"][0].reporter == "reporter3"

    # Third collection: height 102 with only query_id_3
    third_collection = await new_reports_q.get()
    assert len(third_collection) == 1, "Height 102 should have 1 query ID"
    assert "query_id_3" in third_collection
    assert third_collection["query_id_3"][0].query_id == "query_id_3"


@pytest.mark.asyncio
async def test_raw_data_queue_handler_empty_queue(mock_logger):
    """Test handling of an empty queue."""
    raw_data_q = asyncio.Queue()
    new_reports_q = asyncio.Queue()

    # create and run task with short timeout
    height_tracker = HeightTracker()
    task = asyncio.create_task(
        raw_data_queue_handler(raw_data_q, new_reports_q, None, mock_logger, height_tracker, max_iterations=1)
    )

    await raw_data_q.put({})

    await asyncio.sleep(0.1)

    assert new_reports_q.qsize() == 0

    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass


@pytest.mark.asyncio
async def test_raw_data_queue_handler_skips_duplicate_new_report_events(mock_logger):
    """Duplicate websocket report events should not be logged or batched twice."""
    raw_data_q = asyncio.Queue()
    new_reports_q = asyncio.Queue()

    duplicate_report = {
        "result": {
            "events": {
                "tx.height": ["100"],
                "new_report.query_type": ["SpotPrice"],
                "new_report.query_data": ["0x..."],
                "new_report.query_id": ["query_id_1"],
                "new_report.value": ["0x123"],
                "new_report.aggregate_method": ["median"],
                "new_report.cyclelist": ["cycle1"],
                "new_report.reporter_power": ["1000"],
                "new_report.reporter": ["reporter1"],
                "new_report.timestamp": ["1625097600000"],
                "new_report.meta_id": ["meta1"],
                "tx.hash": ["hash1"],
            }
        }
    }
    trigger_report = {
        "result": {
            "events": {
                "tx.height": ["101"],
                "new_report.query_type": ["SpotPrice"],
                "new_report.query_data": ["0x..."],
                "new_report.query_id": ["trigger_query_id"],
                "new_report.value": ["0x456"],
                "new_report.aggregate_method": ["median"],
                "new_report.cyclelist": ["cycle1"],
                "new_report.reporter_power": ["1000"],
                "new_report.reporter": ["reporter2"],
                "new_report.timestamp": ["1625097600001"],
                "new_report.meta_id": ["meta2"],
                "tx.hash": ["hash2"],
            }
        }
    }

    await raw_data_q.put(duplicate_report)
    await raw_data_q.put(duplicate_report)
    await raw_data_q.put(trigger_report)

    height_tracker = HeightTracker()
    await raw_data_queue_handler(raw_data_q, new_reports_q, None, mock_logger, height_tracker, max_iterations=3)

    first_collection = await new_reports_q.get()
    assert len(first_collection["query_id_1"]) == 1

    duplicate_detection_calls = [
        str(call)
        for call in mock_logger.debug.call_args_list
        if "Detected new_report event with query_id: query_id_1" in str(call)
    ]
    assert len(duplicate_detection_calls) == 1


@pytest.mark.asyncio
async def test_raw_data_queue_handler_sequential_same_height(mock_logger):
    """Test handling multiple reports with the same block height.

    Multiple reports at the same height should be batched together.
    When height changes, eacg batch should be processed without mixing heights.
    """
    raw_data_q = asyncio.Queue()
    new_reports_q = asyncio.Queue()

    height_tracker = HeightTracker()

    # height 200, data1.1
    report1 = {
        "result": {
            "events": {
                "tx.height": ["200"],
                "new_report.query_type": ["SpotPrice"],
                "new_report.query_data": ["0x..."],
                "new_report.query_id": ["same_query_id"],
                "new_report.value": ["0x111"],
                "new_report.aggregate_method": ["median"],
                "new_report.cyclelist": ["cycle1"],
                "new_report.reporter_power": ["1000"],
                "new_report.reporter": ["reporter1"],
                "new_report.timestamp": ["1625097600000"],
                "new_report.meta_id": ["meta"],
                "tx.hash": ["hash1"],
            }
        }
    }
    await raw_data_q.put(report1)

    # height 200, data1.2
    report2 = {
        "result": {
            "events": {
                "tx.height": ["200"],
                "new_report.query_type": ["SpotPrice"],
                "new_report.query_data": ["0x..."],
                "new_report.query_id": ["same_query_id"],
                "new_report.value": ["0x222"],
                "new_report.aggregate_method": ["median"],
                "new_report.cyclelist": ["cycle1"],
                "new_report.reporter_power": ["2000"],
                "new_report.reporter": ["reporter2"],
                "new_report.timestamp": ["1625097600000"],
                "new_report.meta_id": ["meta"],
                "tx.hash": ["hash2"],
            }
        }
    }
    await raw_data_q.put(report2)

    # height 201, data2.1
    final_report = {
        "result": {
            "events": {
                "tx.height": ["201"],
                "new_report.query_type": ["SpotPrice"],
                "new_report.query_data": ["0x..."],
                "new_report.query_id": ["other_query_id"],
                "new_report.value": ["0xfinal"],
                "new_report.aggregate_method": ["median"],
                "new_report.cyclelist": ["cycle1"],
                "new_report.reporter_power": ["3000"],
                "new_report.reporter": ["reporter3"],
                "new_report.timestamp": ["1625097600000"],
                "new_report.meta_id": ["meta"],
                "tx.hash": ["hash3"],
            }
        }
    }
    await raw_data_q.put(final_report)

    # height 202, data3
    trigger_report = {
        "result": {
            "events": {
                "tx.height": ["202"],
                "new_report.query_type": ["SpotPrice"],
                "new_report.query_data": ["0x..."],
                "new_report.query_id": ["trigger_query_id"],
                "new_report.value": ["0xtrigger"],
                "new_report.aggregate_method": ["median"],
                "new_report.cyclelist": ["cycle1"],
                "new_report.reporter_power": ["4000"],
                "new_report.reporter": ["reporter4"],
                "new_report.timestamp": ["1625097600000"],
                "new_report.meta_id": ["meta"],
                "tx.hash": ["hash4"],
            }
        }
    }
    await raw_data_q.put(trigger_report)

    # process queue with 4 reports
    await raw_data_queue_handler(raw_data_q, new_reports_q, None, mock_logger, height_tracker, max_iterations=4)

    # should have 3 collections: height 200, height 201, height 202
    assert new_reports_q.qsize() == 3

    # first collection: height 200 with 2 reports
    first_collection = await new_reports_q.get()
    assert "same_query_id" in first_collection

    assert len(first_collection["same_query_id"]) == 2
    assert first_collection["same_query_id"][0].value == "0x111"
    assert first_collection["same_query_id"][1].value == "0x222"

    # second collection: height 201 with one report
    second_collection = await new_reports_q.get()
    assert "other_query_id" in second_collection
    assert "same_query_id" not in second_collection, "Height 201 should not contain height 200 reports"
    assert len(second_collection["other_query_id"]) == 1
    assert second_collection["other_query_id"][0].value == "0xfinal"

    # third collection: height 202 with one report
    third_collection = await new_reports_q.get()
    assert "trigger_query_id" in third_collection
    assert len(third_collection["trigger_query_id"]) == 1


@pytest.mark.asyncio
async def test_new_report_followed_by_aggregate_same_height(mock_logger):
    """Test that new reports are processed when aggregate arrives at same height.

    This tests the critical fix for the single-reporter testnet scenario where
    a bad report is followed immediately by an aggregate report at the same height.
    The new report must be flushed and processed for disputes before the aggregate.
    """
    raw_data_q = asyncio.Queue()
    new_reports_q = asyncio.Queue()
    agg_reports_q = asyncio.Queue()

    # New report at height 100
    new_report_data = {
        "result": {
            "events": {
                "tx.height": ["100"],
                "new_report.query_type": ["SpotPrice"],
                "new_report.query_data": ["0x123"],
                "new_report.query_id": ["83a7f3d48786ac26"],
                "new_report.value": ["0x125690000"],  # Bad value that should be disputed
                "new_report.aggregate_method": ["median"],
                "new_report.cyclelist": ["cycle1"],
                "new_report.reporter_power": ["1000000"],
                "new_report.reporter": ["reporter1"],
                "new_report.timestamp": ["1625097600000"],
                "new_report.meta_id": ["57"],
                "tx.hash": ["hash1"],
            }
        }
    }

    # Aggregate report at the same height 100 - this triggers the EndBlock processing
    aggregate_report_data = {
        "result": {
            "events": {
                "tx.height": ["100"],
                "aggregate_report.query_id": ["83a7f3d48786ac26"],
                "aggregate_report.query_data": ["0x123"],
                "aggregate_report.value": ["0x125690000"],
                "aggregate_report.aggregate_power": ["1000000"],
                "aggregate_report.micro_report_height": ["116"],
            }
        }
    }

    await raw_data_q.put(new_report_data)
    await raw_data_q.put(aggregate_report_data)

    # Process the events - this should process both the new report and aggregate
    height_tracker = HeightTracker()
    await raw_data_queue_handler(raw_data_q, new_reports_q, agg_reports_q, mock_logger, height_tracker, max_iterations=2)

    # Verify the new report was processed (sent to new_reports_q for dispute checking)
    assert not new_reports_q.empty(), "New reports queue should contain the flushed report"
    new_reports = await new_reports_q.get()
    assert "83a7f3d48786ac26" in new_reports, "Should contain the bad report for dispute processing"
    assert len(new_reports["83a7f3d48786ac26"]) == 1, "Should have exactly one report"
    assert new_reports["83a7f3d48786ac26"][0].meta_id == "57", "Should be the correct report"

    # Verify the aggregate report was also processed
    assert not agg_reports_q.empty(), "Aggregate reports queue should contain the aggregate report"
    agg_report = await agg_reports_q.get()
    assert agg_report.query_id == "83a7f3d48786ac26", "Should be the same query ID"
    assert agg_report.micro_report_height == "116", "Should have correct micro report height"

    # Verify event detection is still available in debug logs without polluting operational info logs.
    detection_calls = [str(call) for call in mock_logger.debug.call_args_list if "Detected new_report event" in str(call)]
    assert len(detection_calls) > 0, f"Should have logged event detection. Actual calls: {mock_logger.debug.call_args_list}"


@pytest.mark.asyncio
async def test_two_block_reporting_windows(mock_logger):
    """Test two block reporting window behavior.

    - height 100-101: eth/usd window (8 reporters)
    - height 102-103: btc/usd window (8 reporters)
    - height 104-105: trb/usd window (8 reporters)

    Each window should be processed separately without mixing heights.
    """
    raw_data_q = asyncio.Queue()
    new_reports_q = asyncio.Queue()
    height_tracker = HeightTracker()

    # Helper to create report
    def create_report(height: int, query_id: str, query_type: str, reporter_num: int):
        return {
            "result": {
                "events": {
                    "tx.height": [str(height)],
                    "new_report.query_type": [query_type],
                    "new_report.query_data": ["0x..."],
                    "new_report.query_id": [query_id],
                    "new_report.value": [f"0x{reporter_num:03d}"],
                    "new_report.aggregate_method": ["median"],
                    "new_report.cyclelist": ["cycle1"],
                    "new_report.reporter_power": ["1000"],
                    "new_report.reporter": [f"reporter{reporter_num}"],
                    "new_report.timestamp": ["1625097600000"],
                    "new_report.meta_id": ["meta"],
                    "tx.hash": [f"hash{height}_{reporter_num}"],
                }
            }
        }

    # ETH/USD
    for height in [100, 101]:
        for i in range(1, 9):  # 8 reporters
            await raw_data_q.put(create_report(height, "eth_query_id", "SpotPrice", i))

    # BTC/USD
    for height in [102, 103]:
        for i in range(1, 9):  # 8 reporters
            await raw_data_q.put(create_report(height, "btc_query_id", "SpotPrice", i))

    # TRB/USD
    for height in [104, 105]:
        for i in range(1, 9):  # 8 reporters
            await raw_data_q.put(create_report(height, "trb_query_id", "SpotPrice", i))

    # Process all reports
    await raw_data_queue_handler(
        raw_data_q,
        new_reports_q,
        None,
        mock_logger,
        height_tracker,
        max_iterations=48,  # 3 windows * 2 blocks * 8 reporters
    )

    # Should have 6 collections (one per block height: 100, 101, 102, 103, 104, 105)
    assert new_reports_q.qsize() == 6, f"Expected 6 collections, got {new_reports_q.qsize()}"

    # first collection: height 100 with eth/usd only
    collection_100 = await new_reports_q.get()
    assert len(collection_100) == 1, "Height 100 should have 1 query ID"
    assert "eth_query_id" in collection_100
    assert "btc_query_id" not in collection_100
    assert "trb_query_id" not in collection_100
    assert len(collection_100["eth_query_id"]) == 8, "Height 100 should have 8 eth reports"

    # second collection: height 101 with eth/usd only
    collection_101 = await new_reports_q.get()
    assert len(collection_101) == 1, "Height 101 should have 1 query ID"
    assert "eth_query_id" in collection_101
    assert "btc_query_id" not in collection_101
    assert "trb_query_id" not in collection_101
    assert len(collection_101["eth_query_id"]) == 8, "Height 101 should have 8 eth reports"

    # third collection: height 102 with btc/usd only
    collection_102 = await new_reports_q.get()
    assert len(collection_102) == 1, "Height 102 should have 1 query ID"
    assert "btc_query_id" in collection_102
    assert "eth_query_id" not in collection_102
    assert "trb_query_id" not in collection_102
    assert len(collection_102["btc_query_id"]) == 8, "Height 102 should have 8 btc reports"

    # fourth collection: height 103 with btc/usd only
    collection_103 = await new_reports_q.get()
    assert len(collection_103) == 1, "Height 103 should have 1 query ID"
    assert "btc_query_id" in collection_103
    assert "eth_query_id" not in collection_103
    assert "trb_query_id" not in collection_103
    assert len(collection_103["btc_query_id"]) == 8, "Height 103 should have 8 btc reports"

    # fifth collection: height 104 with trb/usd only
    collection_104 = await new_reports_q.get()
    assert len(collection_104) == 1, "Height 104 should have 1 query ID"
    assert "trb_query_id" in collection_104
    assert "eth_query_id" not in collection_104
    assert "btc_query_id" not in collection_104
    assert len(collection_104["trb_query_id"]) == 8, "Height 104 should have 8 trb reports"

    # sixth collection: height 105 with trb/usd only
    collection_105 = await new_reports_q.get()
    assert len(collection_105) == 1, "Height 105 should have 1 query ID"
    assert "trb_query_id" in collection_105
    assert "eth_query_id" not in collection_105
    assert "btc_query_id" not in collection_105
    assert len(collection_105["trb_query_id"]) == 8, "Height 105 should have 8 trb reports"


@pytest.mark.asyncio
async def test_fast_block_height_advance_flushes_immediately(mock_logger):
    """A <2s reporting cycle must still flush on height-advance, not wait for BATCH_TIMEOUT.

    Reports arrive ~3.2s apart at 1.6s blocks. That gap is far below
    BATCH_TIMEOUT_SECONDS, so the previous height must be queued as soon as
    the next height's first report is seen.
    """
    raw_data_q = asyncio.Queue()
    new_reports_q = asyncio.Queue()
    clock = {"now": 1_000.0}

    with patch("layer_values_monitor.monitor.time.time", side_effect=lambda: clock["now"]):
        handler = asyncio.create_task(
            raw_data_queue_handler(raw_data_q, new_reports_q, None, mock_logger, HeightTracker(), max_iterations=4)
        )
        await raw_data_q.put(_report_event(100, "eth_usd", "0x1", "reporter1", "hash1"))
        await raw_data_q.put(_report_event(100, "eth_usd", "0x2", "reporter2", "hash2"))
        await raw_data_q.join()
        assert new_reports_q.empty(), "Same-height reports should wait for the next height"

        clock["now"] += 3.2  # two ~1.6s blocks
        await raw_data_q.put(_report_event(102, "btc_usd", "0x3", "reporter1", "hash3"))
        await raw_data_q.put(_report_event(104, "trb_usd", "0x4", "reporter1", "hash4"))
        await handler

    assert new_reports_q.qsize() == 3
    height_100 = await new_reports_q.get()
    assert len(height_100["eth_usd"]) == 2
    height_102 = await new_reports_q.get()
    assert len(height_102["btc_usd"]) == 1
    height_104 = await new_reports_q.get()
    assert len(height_104["trb_usd"]) == 1


@pytest.mark.asyncio
async def test_slow_block_gap_does_not_split_new_height(mock_logger):
    """A ~21s gap (two ~10.4s blocks) must not flush via BATCH_TIMEOUT.

    The 5s timeout used to fire on the first report of a new height after an
    idle gap, splitting that height's burst. Height-advance remains the flush
    trigger at both fast and slow block times.
    """
    raw_data_q = asyncio.Queue()
    new_reports_q = asyncio.Queue()
    clock = {"now": 1_000.0}

    with patch("layer_values_monitor.monitor.time.time", side_effect=lambda: clock["now"]):
        handler = asyncio.create_task(
            raw_data_queue_handler(raw_data_q, new_reports_q, None, mock_logger, HeightTracker(), max_iterations=6)
        )
        await raw_data_q.put(_report_event(100, "eth_usd", "0x1", "reporter1", "hash1"))
        await raw_data_q.put(_report_event(102, "btc_usd", "0x2", "reporter1", "hash2"))
        await raw_data_q.join()
        assert new_reports_q.qsize() == 1
        await new_reports_q.get()  # flushed height 100

        clock["now"] += 20.8  # two ~10.4s blocks
        await raw_data_q.put(_report_event(104, "trb_usd", "0x3", "reporter1", "hash3"))
        await raw_data_q.put(_report_event(104, "trb_usd", "0x4", "reporter2", "hash4"))
        await raw_data_q.put(_report_event(104, "trb_usd", "0x5", "reporter3", "hash5"))
        await raw_data_q.put(_report_event(106, "usdc_usd", "0x6", "reporter1", "hash6"))
        await handler

    assert new_reports_q.qsize() == 3
    height_102 = await new_reports_q.get()
    assert len(height_102["btc_usd"]) == 1
    height_104 = await new_reports_q.get()
    assert len(height_104["trb_usd"]) == 3, "All reports from height 104 must stay in one batch"
    height_106 = await new_reports_q.get()
    assert len(height_106["usdc_usd"]) == 1
    timeout_logs = [str(call) for call in mock_logger.debug.call_args_list if "timeout (" in str(call)]
    assert timeout_logs == []


@pytest.mark.asyncio
async def test_batch_timeout_still_splits_after_long_same_height_stall(mock_logger):
    """BATCH_TIMEOUT remains a safety valve if the same height is collected too long."""
    raw_data_q = asyncio.Queue()
    new_reports_q = asyncio.Queue()
    clock = {"now": 1_000.0}

    with patch("layer_values_monitor.monitor.time.time", side_effect=lambda: clock["now"]):
        handler = asyncio.create_task(
            raw_data_queue_handler(raw_data_q, new_reports_q, None, mock_logger, HeightTracker(), max_iterations=2)
        )
        await raw_data_q.put(_report_event(100, "eth_usd", "0x1", "reporter1", "hash1"))
        await raw_data_q.join()
        assert new_reports_q.empty()

        clock["now"] += BATCH_TIMEOUT_SECONDS + 0.1
        await raw_data_q.put(_report_event(100, "eth_usd", "0x2", "reporter2", "hash2"))
        await handler

    assert new_reports_q.qsize() == 1
    flushed = await new_reports_q.get()
    assert len(flushed["eth_usd"]) == 2


@pytest.mark.asyncio
async def test_idle_timeout_flushes_last_batch_without_next_event(mock_logger):
    """The last batch of a quiet period must flush on the timer, not on the next event.

    Previously the drain loop only re-checked the timeout when a new message
    arrived, so a lone report could sit uninspected until unrelated chain
    traffic triggered a drain.
    """
    raw_data_q = asyncio.Queue()
    new_reports_q = asyncio.Queue()

    with patch("layer_values_monitor.monitor.BATCH_TIMEOUT_SECONDS", 0.2):
        handler = asyncio.create_task(raw_data_queue_handler(raw_data_q, new_reports_q, None, mock_logger, HeightTracker()))
        await raw_data_q.put(_report_event(100, "eth_usd", "0x1", "reporter1", "hash1"))

        batch = await asyncio.wait_for(new_reports_q.get(), timeout=5)
        assert len(batch["eth_usd"]) == 1
        idle_flush_logs = [str(call) for call in mock_logger.debug.call_args_list if "idle timeout" in str(call)]
        assert idle_flush_logs, "Flush must be attributed to the idle timeout"

        handler.cancel()
        try:
            await handler
        except asyncio.CancelledError:
            pass


@pytest.mark.asyncio
async def test_same_height_duplicate_after_idle_flush_is_not_reinspected(mock_logger):
    """Dedup is per height: an idle-timeout flush must not make a replayed identical event count again."""
    raw_data_q = asyncio.Queue()
    new_reports_q = asyncio.Queue()
    event = _report_event(100, "eth_usd", "0x1", "reporter1", "hash1")

    with patch("layer_values_monitor.monitor.BATCH_TIMEOUT_SECONDS", 0.05):
        handler = asyncio.create_task(
            raw_data_queue_handler(raw_data_q, new_reports_q, None, mock_logger, HeightTracker(), max_iterations=2)
        )
        await raw_data_q.put(event)
        await asyncio.wait_for(new_reports_q.get(), timeout=5)
        await raw_data_q.put(event)
        await asyncio.wait_for(handler, timeout=5)

    assert new_reports_q.empty(), "The identical same-height event was inspected a second time"


@pytest.mark.asyncio
async def test_same_height_duplicate_after_size_flush_is_not_reinspected(mock_logger):
    """A size-threshold flush must not reset dedup either."""
    raw_data_q = asyncio.Queue()
    new_reports_q = asyncio.Queue()
    event = _report_event(100, "eth_usd", "0x1", "reporter1", "hash1")
    for _ in range(2):
        raw_data_q.put_nowait(event)

    with patch("layer_values_monitor.monitor.MAX_BATCH_SIZE", 1):
        await raw_data_queue_handler(raw_data_q, new_reports_q, None, mock_logger, HeightTracker(), max_iterations=2)

    assert new_reports_q.qsize() == 1


@pytest.mark.asyncio
async def test_same_height_duplicate_after_aggregate_flush_is_not_reinspected(mock_logger):
    """An aggregate-report flush must not reset dedup."""
    raw_data_q = asyncio.Queue()
    new_reports_q = asyncio.Queue()
    agg_reports_q = asyncio.Queue()
    event = _report_event(100, "eth_usd", "0x1", "reporter1", "hash1")
    aggregate = {
        "result": {
            "events": {
                "aggregate_report.query_id": ["eth_usd"],
                "aggregate_report.query_data": ["0x"],
                "aggregate_report.value": ["0x1"],
                "aggregate_report.aggregate_power": ["1"],
                "aggregate_report.micro_report_height": ["99"],
            }
        }
    }
    for item in (event, aggregate, event):
        raw_data_q.put_nowait(item)

    await raw_data_queue_handler(raw_data_q, new_reports_q, agg_reports_q, mock_logger, HeightTracker(), max_iterations=3)

    assert new_reports_q.qsize() == 1


def _multi_report_event(height: int, reporters: list[str], values: list[str], tx_hash: str = "hashM") -> dict:
    """A live Tx frame for one tx carrying several reports: new_report.* are parallel lists."""
    n = len(reporters)
    return {
        "result": {
            "events": {
                "tx.height": [str(height)],
                "new_report.query_type": ["SpotPrice"] * n,
                "new_report.query_data": ["0x..."] * n,
                "new_report.query_id": [f"q{i}" for i in range(n)],
                "new_report.value": values,
                "new_report.aggregate_method": ["median"] * n,
                "new_report.cyclelist": ["cycle1"] * n,
                "new_report.reporter_power": ["1000"] * n,
                "new_report.reporter": reporters,
                "new_report.timestamp": ["1625097600000"] * n,
                "new_report.meta_id": ["meta"] * n,
                "tx.hash": [tx_hash],
            }
        }
    }


async def _run_handler(frames: list[dict], logger, tracker: HeightTracker | None = None) -> list:
    raw_q: asyncio.Queue = asyncio.Queue()
    out_q: asyncio.Queue = asyncio.Queue()
    for frame in frames:
        raw_q.put_nowait(frame)
    await raw_data_queue_handler(raw_q, out_q, None, logger, tracker or HeightTracker(), max_iterations=len(frames))
    reports = []
    while not out_q.empty():
        for group in out_q.get_nowait().values():
            reports.extend(group)
    return reports


@pytest.mark.asyncio
async def test_every_report_in_a_multi_report_tx_is_inspected(mock_logger):
    reports = await _run_handler([_multi_report_event(10, ["rep_a", "rep_b"], ["0xaa", "0xbb"])], mock_logger)
    assert {(r.reporter, r.value, r.tx_hash) for r in reports} == {("rep_a", "0xaa", "hashM"), ("rep_b", "0xbb", "hashM")}


@pytest.mark.asyncio
async def test_misaligned_report_lists_are_dropped_with_warning(mock_logger):
    frame = _multi_report_event(10, ["rep_a", "rep_b"], ["0xaa", "0xbb"])
    frame["result"]["events"]["new_report.value"] = ["0xaa"]
    good = _report_event(11, "qg", "0xcc", "rep_c", "hashC")
    reports = await _run_handler([frame, good], mock_logger)
    assert [r.reporter for r in reports] == ["rep_c"], "Nothing from the misaligned frame may be paired"
    assert any("misaligned" in str(c) for c in mock_logger.warning.call_args_list)


@pytest.mark.asyncio
async def test_non_numeric_height_is_malformed_and_handler_survives(mock_logger):
    bad = _report_event(10, "q1", "0x1", "rep_a", "h1")
    bad["result"]["events"]["tx.height"] = ["not-a-number"]
    good = _report_event(11, "q2", "0x2", "rep_b", "h2")
    reports = await _run_handler([bad, good], mock_logger)
    assert [r.reporter for r in reports] == ["rep_b"]
    assert any("malformed" in str(c) for c in mock_logger.warning.call_args_list)


@pytest.mark.asyncio
async def test_replay_then_live_overlap_is_inspected_once(mock_logger):
    """Heights replayed by catch-up and then delivered live (even after newer heights) are not re-inspected."""
    replayed = [_report_event(h, f"q{h}", "0x1", "rep", f"h{h}") for h in (10, 11, 12)]
    live_again = [_report_event(h, f"q{h}", "0x1", "rep", f"h{h}") for h in (11, 12, 13)]
    reports = await _run_handler([*replayed, *live_again], mock_logger)
    assert sorted(r.tx_hash for r in reports) == ["h10", "h11", "h12", "h13"]


@pytest.mark.asyncio
async def test_dedup_window_drops_only_old_keys(mock_logger):
    """Keys far behind the current height are forgotten so the set stays bounded."""
    tracker = HeightTracker(max_catchup_blocks=15)
    frames = [_report_event(1, "q", "0x1", "rep", "h1"), _report_event(500, "q", "0x1", "rep", "h500")]
    frames.append(_report_event(1, "q", "0x1", "rep", "h1"))  # far outside the window: treated as new
    reports = await _run_handler(frames, mock_logger, tracker)
    assert [r.tx_hash for r in reports].count("h1") == 2


@pytest.fixture
def progress(tmp_path, monkeypatch):
    ledger = BridgeLedger(str(tmp_path / "ledger.db"))
    monkeypatch.setattr("layer_values_monitor.catchup.get_bridge_ledger", lambda: ledger)
    yield ledger
    ledger.close()


@pytest.mark.asyncio
async def test_restart_during_first_batch_and_after_partial_block(progress, mock_logger):
    tracker = HeightTracker(chain_id="local")
    first = _report_event(20, "q", "1", "a", "tx")
    other = _report_event(20, "q", "2", "b", "tx")
    reports = await _run_handler([first], mock_logger, tracker)
    tracker.observe(24)
    crashed = HeightTracker(chain_id="local")
    assert crashed.get_missed_range(24) == (20, 24)
    assert not crashed.completed
    tracker.inspected([reports[0].event_key])
    resumed = HeightTracker(chain_id="local")
    replayed = await _run_handler([first, other], mock_logger, resumed)
    assert [r.reporter for r in replayed] == ["b"]
    assert HeightTracker(chain_id="another").replay_cursor == 0


@pytest.mark.asyncio
async def test_second_crash_does_not_skip_a_height_still_being_replayed(progress, mock_logger):
    tracker = HeightTracker(chain_id="local")
    frames = [_report_event(h, "q", "1", "a", str(h)) for h in (20, 21, 22)]
    reports = await _run_handler(frames, mock_logger, tracker)
    tracker.inspected([reports[-1].event_key])
    resumed = HeightTracker(chain_id="local")
    (first,) = await _run_handler(frames[:1], mock_logger, resumed)
    resumed.inspected([first.event_key])
    # Another crash before the next replay frame even reaches the queue.
    again = HeightTracker(chain_id="local")
    assert again.replay_cursor <= 21
    assert [r.height for r in await _run_handler(frames, mock_logger, again)] == [21]


@pytest.mark.asyncio
async def test_overdue_backlog_does_not_rewrite_progress_outside_the_replay_limit(progress, mock_logger):
    tracker = HeightTracker(max_catchup_blocks=2, chain_id="local")
    frames = [_report_event(h, "q", "1", "a", str(h)) for h in (10, 11, 12, 13)]
    reports = await _run_handler(frames, mock_logger, tracker)
    before = progress.conn.total_changes
    tracker.inspected([reports[0].event_key])
    assert progress.conn.total_changes == before
    assert HeightTracker(chain_id="local").replay_cursor == 10
    tracker.inspected([reports[-1].event_key])
    before = progress.conn.total_changes
    tracker.inspected([reports[1].event_key])
    assert progress.conn.total_changes == before
    resumed = HeightTracker(max_catchup_blocks=2, chain_id="local")
    assert resumed.get_missed_range(13) == (12, 13)
    assert [r.height for r in await _run_handler(frames[-2:], mock_logger, resumed)] == [12]


@pytest.mark.asyncio
@pytest.mark.parametrize("later_height", [False, True])
async def test_crash_during_parallel_queries_replays_only_the_unfinished_report(
    progress, mock_logger, monkeypatch, later_height
):
    tracker = HeightTracker(chain_id="local")
    frames = [_multi_report_event(398, ["fast", "slow"], ["1", "2"])]
    if later_height:
        frames.append(_report_event(399, "q2", "3", "later", "other"))
    raw, batches = asyncio.Queue(), asyncio.Queue()
    for frame in frames:
        raw.put_nowait(frame)
    raw.put_nowait(None)
    await raw_data_queue_handler(raw, batches, None, mock_logger, tracker)
    started = set()
    running = asyncio.Event()
    stopped = asyncio.Event()

    async def inspect(group, *_):
        reporter = group[0].reporter
        started.add(reporter)
        if len(started) == len(frames) + 1:
            running.set()
        if reporter == "slow":
            try:
                await asyncio.Future()
            finally:
                stopped.set()
        return True

    monkeypatch.setattr("layer_values_monitor.monitor.inspect_reports", inspect)
    worker = asyncio.create_task(new_reports_queue_handler(batches, asyncio.Queue(), MagicMock(), mock_logger, tracker))
    try:
        await asyncio.wait_for(running.wait(), 2)
        # Reopen while the slow group is still blocked, before any shutdown cleanup can run.
        resumed = HeightTracker(chain_id="local")
        assert resumed.replay_cursor == 398
        assert [r.reporter for r in await _run_handler(frames, mock_logger, resumed)] == ["slow"]
    finally:
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)
    assert stopped.is_set(), "The unfinished inspection must not outlive its worker"
    assert "slow" not in {key[4] for key in HeightTracker(chain_id="local").completed}


@pytest.mark.asyncio
@pytest.mark.parametrize("raise_in_second", [False, True])
async def test_interrupted_reports_sharing_one_feed(progress, mock_logger, monkeypatch, raise_in_second):
    tracker = HeightTracker(chain_id="local")
    frame = _multi_report_event(42, ["first", "second"], ["01", "02"])
    frame["result"]["events"].update({"new_report.query_type": ["EVMCall"] * 2, "new_report.query_id": ["q"] * 2})
    raw, batches = asyncio.Queue(), asyncio.Queue()
    raw.put_nowait(frame)
    raw.put_nowait(None)
    await raw_data_queue_handler(raw, batches, None, mock_logger, tracker)
    second = asyncio.Event()

    async def inspect(report, *args, **kwargs):
        if report.reporter == "second":
            second.set()
            if raise_in_second:
                raise RuntimeError("inspection failed")
            await asyncio.Future()

    watcher = MagicMock()
    watcher.is_deprecated_query_type.return_value = False
    query = MagicMock()
    query.value_type.decode.return_value = (b"\x01", 10)
    monkeypatch.setattr("layer_values_monitor.monitor.get_query", lambda _: query)
    monkeypatch.setattr("layer_values_monitor.monitor.get_feed", AsyncMock())
    fetch = AsyncMock(return_value=((b"\x01", 10), 10))
    monkeypatch.setattr("layer_values_monitor.monitor.fetch_value_cached", fetch)
    monkeypatch.setattr("layer_values_monitor.monitor.inspect", inspect)
    worker = asyncio.create_task(new_reports_queue_handler(batches, asyncio.Queue(), watcher, mock_logger, tracker))
    try:
        await asyncio.wait_for(second.wait(), 2)
        if raise_in_second:
            await asyncio.wait_for(batches.join(), 2)
        fetch.assert_awaited_once()
        resumed = HeightTracker(chain_id="local")
        assert [r.reporter for r in await _run_handler([frame], mock_logger, resumed)] == ["second"]
    finally:
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["metrics", "spot_feed", "evm_value", "bridge_config", "unsupported"])
async def test_restart_retries_unavailable_lookups_but_not_terminal_alerts(progress, mock_logger, monkeypatch, failure):
    tracker = HeightTracker(chain_id="local")
    frame = _report_event(20, "q", "01", "a", "tx")
    kind = {"evm_value": "EVMCall", "bridge_config": "TRBBridgeV2"}.get(failure, "SpotPrice")
    frame["result"]["events"]["new_report.query_type"] = [kind]
    watcher = MagicMock()
    watcher.is_supported_query_type.return_value = failure != "unsupported"
    watcher.is_deprecated_query_type.return_value = False
    if failure == "metrics":
        watcher.get_metrics_for_query.return_value = None
    monkeypatch.setattr("layer_values_monitor.monitor.resolve_contract_address", lambda *a, **kw: None)
    monkeypatch.setattr("layer_values_monitor.monitor.get_query", MagicMock())
    monkeypatch.setattr("telliot_feeds.queries.query_catalog.query_catalog.find", lambda **kw: [1])
    monkeypatch.setattr(
        "layer_values_monitor.monitor.get_feed", AsyncMock(return_value=None if failure == "spot_feed" else 1)
    )
    monkeypatch.setattr("layer_values_monitor.monitor.fetch_value_cached", AsyncMock(return_value=None))
    alert = AsyncMock()
    monkeypatch.setattr("layer_values_monitor.monitor.send_unsupported_query_alert", alert)
    raw, batches = asyncio.Queue(), asyncio.Queue()
    raw.put_nowait(frame)
    raw.put_nowait(None)
    await raw_data_queue_handler(raw, batches, None, mock_logger, tracker)
    worker = asyncio.create_task(new_reports_queue_handler(batches, asyncio.Queue(), watcher, mock_logger, tracker))
    try:
        await asyncio.wait_for(batches.join(), 2)
    finally:
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)
    mock_logger.exception.assert_not_called()
    replayed = await _run_handler([frame], mock_logger, HeightTracker(chain_id="local"))
    if failure == "unsupported":
        alert.assert_awaited_once()
        assert not replayed
    else:
        assert [r.tx_hash for r in replayed] == ["tx"]


@pytest.mark.asyncio
async def test_shutdown_flushes_and_waits_for_parallel_inspections(progress, mock_logger, monkeypatch):
    tracker = HeightTracker(chain_id="local")
    raw, batches = asyncio.Queue(), asyncio.Queue()
    slow = asyncio.Event()

    async def inspect(group, *_):
        if group[0].height == 10:
            await slow.wait()
        return True

    monkeypatch.setattr("layer_values_monitor.monitor.inspect_reports", inspect)
    for height in (10, 11):
        raw.put_nowait(_report_event(height, "q", "1", "a", str(height)))
    raw.put_nowait(None)
    await raw_data_queue_handler(raw, batches, None, mock_logger, tracker)
    worker = asyncio.create_task(new_reports_queue_handler(batches, asyncio.Queue(), MagicMock(), mock_logger, tracker))
    try:
        async with asyncio.timeout(1):
            while not tracker.completed:
                await asyncio.sleep(0)
        during = HeightTracker(chain_id="local")
        assert during.replay_cursor == 10
        assert {key[0] for key in during.completed} == {11}
        slow.set()
        await asyncio.wait_for(batches.join(), 1)
        assert HeightTracker(chain_id="local").replay_cursor == 11
    finally:
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)


@pytest.mark.asyncio
async def test_restart_retries_failed_group_and_preserves_replay_gap(progress, mock_logger, monkeypatch):
    tracker = HeightTracker(chain_id="local")
    tracker.observe(21)
    tracker.remember_gap(21)
    raw, batches = asyncio.Queue(), asyncio.Queue()
    frame = _multi_report_event(23, ["a", "b"], ["1", "2"])
    raw.put_nowait(frame)
    raw.put_nowait(None)
    await raw_data_queue_handler(raw, batches, None, mock_logger, tracker)

    async def inspect(group, *_):
        if group[0].reporter == "a":
            raise RuntimeError("failed inspection")
        return True

    monkeypatch.setattr("layer_values_monitor.monitor.inspect_reports", inspect)
    worker = asyncio.create_task(new_reports_queue_handler(batches, asyncio.Queue(), MagicMock(), mock_logger, tracker))
    try:
        await asyncio.wait_for(batches.join(), 1)
    finally:
        worker.cancel()
        await asyncio.gather(worker, return_exceptions=True)
    resumed = HeightTracker(chain_id="local")
    assert resumed.get_missed_range(24) == (21, 24)
    assert [r.reporter for r in await _run_handler([frame], mock_logger, resumed)] == ["a"]
