import asyncio
import json
import logging
from unittest.mock import AsyncMock, MagicMock, patch

from layer_values_monitor.catchup import HeightTracker
from layer_values_monitor.monitor import (
    WS_MAX_MESSAGE_BYTES,
    WS_PING_INTERVAL_SECONDS,
    WS_PING_TIMEOUT_SECONDS,
    WebSocketSubscriptionError,
    _subscribe_to_queries,
    listen_to_websocket_events,
)

import pytest
import websockets

mock_logger = MagicMock(spec=logging.Logger)


@pytest.fixture(autouse=True)
def _quiet_catchup(monkeypatch):
    """Keep catch-up out of listener tests unless a test exercises it.

    The listener now runs a clamped replay before the first connection; without this
    every test would hit the network through get_current_height, and a real height
    would trigger a real 15-block replay pass.
    """
    monkeypatch.setattr("layer_values_monitor.monitor.get_current_height", AsyncMock(return_value=None))
    monkeypatch.setattr("layer_values_monitor.monitor.process_missed_blocks", AsyncMock())


@pytest.mark.asyncio
async def test_websocket_connection(mock_websockets_connect, mock_websocket, event_queue):
    uri = "test-server.com"
    expected_query = json.dumps(
        {
            "jsonrpc": "2.0",
            "method": "subscribe",
            "id": 1,
            "params": {"query": "new_report.reporter_power > 0"},
        }
    )

    mock_websocket.recv.side_effect = websockets.ConnectionClosed(None, None)

    queries = ["new_report.reporter_power > 0"]
    listener_task = asyncio.create_task(listen_to_websocket_events(uri, queries, event_queue, mock_logger, HeightTracker()))
    await asyncio.sleep(0.1)

    mock_websockets_connect.assert_called_once_with(
        "ws://test-server.com/websocket",
        ping_interval=WS_PING_INTERVAL_SECONDS,
        ping_timeout=WS_PING_TIMEOUT_SECONDS,
        max_size=WS_MAX_MESSAGE_BYTES,
    )
    mock_websocket.send.assert_called_once_with(expected_query)

    listener_task.cancel()
    try:
        await listener_task
    except asyncio.CancelledError:
        pass


@pytest.mark.asyncio
async def test_message_processing(mock_websockets_connect, mock_websocket, event_queue, test_report_messages):
    uri = "test-server.com"
    test_messages = test_report_messages[:3]
    message_index = 0

    async def mock_recv():
        nonlocal message_index
        if message_index < len(test_messages):
            message = test_messages[message_index]
            message_index += 1
            return message
        else:
            raise websockets.ConnectionClosed(None, None)

    mock_websocket.recv.side_effect = mock_recv

    queries = ["new_report.reporter_power > 0"]
    listener_task = asyncio.create_task(listen_to_websocket_events(uri, queries, event_queue, mock_logger, HeightTracker()))
    await asyncio.sleep(0.1)

    listener_task.cancel()
    try:
        await listener_task
    except asyncio.CancelledError:
        pass

    expected_events = test_messages[1:]
    assert event_queue.qsize() == len(expected_events)

    for expected_message in expected_events:
        message = await event_queue.get()
        assert message == json.loads(expected_message)


@pytest.mark.asyncio
async def test_connection_closed_handling(mock_websockets_connect, mock_websocket, event_queue):
    uri = "test-server.com"

    mock_websocket.recv.side_effect = websockets.ConnectionClosed(None, None)

    with patch("layer_values_monitor.main.logger") as patched_logger:
        queries = ["new_report.reporter_power > 0"]
        height_tracker = HeightTracker()
        listener_task = asyncio.create_task(
            listen_to_websocket_events(uri, queries, event_queue, patched_logger, height_tracker)
        )
        await asyncio.sleep(0.1)

        listener_task.cancel()
        try:
            await listener_task
        except asyncio.CancelledError:
            pass

        patched_logger.warning.assert_called_with("WebSocket connection closed: no close frame received or sent")

        patched_logger.info.assert_any_call("going through the retry phase since connection was closed")


@pytest.mark.asyncio
async def test_multiple_messages_before_close(mock_websockets_connect, mock_websocket, event_queue, test_report_messages):
    uri = "test-server.com"
    test_messages = test_report_messages

    mock_websocket.recv.side_effect = test_messages + [websockets.ConnectionClosed(None, None)]
    queries = ["new_report.reporter_power > 0"]
    listener_task = asyncio.create_task(listen_to_websocket_events(uri, queries, event_queue, mock_logger, HeightTracker()))
    await asyncio.sleep(0.1)

    listener_task.cancel()
    try:
        await listener_task
    except asyncio.CancelledError:
        pass
    expected_events = test_messages[1:]
    assert event_queue.qsize() == len(expected_events)

    for expected_message in expected_events:
        message = await event_queue.get()
        assert message == json.loads(expected_message)


@pytest.mark.asyncio
async def test_subscription_retries_after_rejection(event_queue):
    websocket = AsyncMock()
    websocket.recv.side_effect = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": -32602, "message": "invalid query"}}),
        json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}}),
    ]
    logger = MagicMock(spec=logging.Logger)
    query = "new_report.reporter_power > 0"

    await _subscribe_to_queries(
        websocket,
        [query],
        event_queue,
        logger,
        max_attempts=3,
        ack_timeout=0.1,
        retry_delay=0,
    )

    assert websocket.send.await_count == 2
    logger.error.assert_called_once()
    logger.info.assert_called_once_with(f"WebSocket subscription confirmed: {query}")


@pytest.mark.asyncio
async def test_subscription_errors_after_retry_limit(event_queue):
    websocket = AsyncMock()
    rejection = json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"code": -32602, "message": "invalid query"}})
    websocket.recv.side_effect = [rejection, rejection, rejection]
    logger = MagicMock(spec=logging.Logger)

    with pytest.raises(WebSocketSubscriptionError, match="after 3 attempts"):
        await _subscribe_to_queries(
            websocket,
            ["invalid query"],
            event_queue,
            logger,
            max_attempts=3,
            ack_timeout=0.1,
            retry_delay=0,
        )

    assert websocket.send.await_count == 3
    assert logger.error.call_count == 3


def _heartbeat_message(height: int) -> str:
    """Build a tm.event='NewBlock' heartbeat payload (CometBFT 0.38 shape: no block.height event)."""
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "events": {"tm.event": ["NewBlock"]},
                "data": {
                    "type": "tendermint/event/NewBlock",
                    "value": {"block": {"header": {"height": str(height)}}},
                },
            },
        }
    )


def _drain_then_hang(messages: list):
    """recv() that replays messages once, then blocks forever (healthy silent socket)."""

    async def mock_recv():
        if messages:
            return messages.pop(0)
        await asyncio.sleep(3600)

    return mock_recv


@pytest.mark.asyncio
async def test_newblock_heartbeat_updates_tracker_without_queueing(
    mock_websockets_connect, mock_websocket, event_queue
):
    """Heartbeats feed the height tracker but stay out of the raw queue."""
    uri = "test-server.com"
    ack = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}})
    messages = [ack, _heartbeat_message(101)]
    mock_websocket.recv.side_effect = _drain_then_hang(messages)

    height_tracker = HeightTracker()
    listener_task = asyncio.create_task(
        listen_to_websocket_events(uri, ["tm.event='NewBlock'"], event_queue, mock_logger, height_tracker)
    )
    await asyncio.sleep(0.1)

    assert height_tracker.last_observed_height == 101, "Heartbeat block height must update the observed cursor"
    assert height_tracker.last_height == 0, "A heartbeat must not move the catch-up cursor"
    assert event_queue.empty(), "Heartbeats must not reach the queue handler"

    listener_task.cancel()
    try:
        await listener_task
    except asyncio.CancelledError:
        pass


@pytest.mark.asyncio
async def test_stall_watchdog_forces_reconnect_when_silent_chain_advances(
    mock_websockets_connect, mock_websocket, event_queue
):
    """Silence + advancing height = wedged subscription: the watchdog must close the socket."""
    uri = "test-server.com"
    ack = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}})
    messages = [ack, _heartbeat_message(101)]
    mock_websocket.recv.side_effect = _drain_then_hang(messages)

    closed = asyncio.Event()

    async def fake_close(*args, **kwargs):
        closed.set()

    mock_websocket.close.side_effect = fake_close
    logger = MagicMock(spec=logging.Logger)
    height_tracker = HeightTracker()

    with (
        patch("layer_values_monitor.monitor.WS_STALL_TIMEOUT_SECONDS", 0.5),
        patch("layer_values_monitor.monitor.get_current_height", AsyncMock(return_value=120)),
    ):
        listener_task = asyncio.create_task(
            listen_to_websocket_events(uri, ["tm.event='NewBlock'"], event_queue, logger, height_tracker)
        )
        await asyncio.wait_for(closed.wait(), timeout=10)

    assert any("forcing reconnect" in str(call) for call in logger.warning.call_args_list)

    listener_task.cancel()
    try:
        await listener_task
    except asyncio.CancelledError:
        pass


@pytest.mark.asyncio
async def test_stall_watchdog_holds_when_chain_height_not_advancing(
    mock_websockets_connect, mock_websocket, event_queue
):
    """A halted chain (height not advancing) must not trigger reconnect churn."""
    uri = "test-server.com"
    ack = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}})
    messages = [ack, _heartbeat_message(101)]
    mock_websocket.recv.side_effect = _drain_then_hang(messages)

    mock_websocket.close = AsyncMock()
    height_tracker = HeightTracker()

    with (
        patch("layer_values_monitor.monitor.WS_STALL_TIMEOUT_SECONDS", 0.5),
        patch("layer_values_monitor.monitor.get_current_height", AsyncMock(return_value=101)),
    ):
        listener_task = asyncio.create_task(
            listen_to_websocket_events(uri, ["tm.event='NewBlock'"], event_queue, mock_logger, height_tracker)
        )
        await asyncio.sleep(2.0)  # several probe cycles with silence
        mock_websocket.close.assert_not_awaited()
        listener_task.cancel()
        try:
            await listener_task
        except asyncio.CancelledError:
            pass


@pytest.mark.asyncio
async def test_stall_watchdog_probe_failure_keeps_connection(
    mock_websockets_connect, mock_websocket, event_queue
):
    """An unreachable height probe is not proof of a wedge: the socket must stay open."""
    uri = "test-server.com"
    ack = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}})
    messages = [ack, _heartbeat_message(101)]
    mock_websocket.recv.side_effect = _drain_then_hang(messages)

    mock_websocket.close = AsyncMock()
    height_tracker = HeightTracker()

    with (
        patch("layer_values_monitor.monitor.WS_STALL_TIMEOUT_SECONDS", 0.5),
        patch("layer_values_monitor.monitor.get_current_height", AsyncMock(return_value=None)),
    ):
        listener_task = asyncio.create_task(
            listen_to_websocket_events(uri, ["tm.event='NewBlock'"], event_queue, mock_logger, height_tracker)
        )
        await asyncio.sleep(2.0)  # several failed probe cycles with silence
        mock_websocket.close.assert_not_awaited()
        listener_task.cancel()
        try:
            await listener_task
        except asyncio.CancelledError:
            pass


def _block_with_new_report() -> dict:
    return {"txs_results": [{"events": [{"type": "new_report", "attributes": []}]}]}


@pytest.mark.asyncio
async def test_partial_wedge_reconnects_when_gap_block_has_a_report(
    mock_websockets_connect, mock_websocket, event_queue
):
    """Heartbeats flowing with a new_report two blocks behind the tip means the attribute stream missed it."""
    uri = "test-server.com"
    ack = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}})
    messages = [ack]
    heights = [109]  # first heartbeat is 110; later blocks are judged

    async def mock_recv():
        if messages:
            return messages.pop(0)
        await asyncio.sleep(0.05)
        heights.append(heights[-1] + 1)
        return _heartbeat_message(heights[-1])

    mock_websocket.recv.side_effect = mock_recv
    closed = asyncio.Event()

    async def fake_close(*args, **kwargs):
        closed.set()

    mock_websocket.close.side_effect = fake_close
    logger = MagicMock(spec=logging.Logger)
    height_tracker = HeightTracker()

    with (
        patch("layer_values_monitor.monitor.WS_STALL_TIMEOUT_SECONDS", 2.0),
        patch("layer_values_monitor.monitor.get_current_height", AsyncMock(return_value=None)),
        patch(
            "layer_values_monitor.monitor.query_block_events",
            AsyncMock(return_value=_block_with_new_report()),
        ) as query,
    ):
        listener_task = asyncio.create_task(
            listen_to_websocket_events(uri, ["tm.event='NewBlock'"], event_queue, logger, height_tracker)
        )
        await asyncio.wait_for(closed.wait(), timeout=10)

    query.assert_awaited()
    assert query.await_args.args[1] > 110, "Only blocks after the first heartbeat may be judged"
    assert any("forcing reconnect" in str(call) for call in logger.warning.call_args_list)

    listener_task.cancel()
    try:
        await listener_task
    except asyncio.CancelledError:
        pass


@pytest.mark.asyncio
async def test_partial_wedge_holds_when_gap_block_has_no_report(
    mock_websockets_connect, mock_websocket, event_queue
):
    """A quiet gap is not a missed subscription: heartbeats alone must not close the socket."""
    uri = "test-server.com"
    ack = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}})
    messages = [ack]

    async def mock_recv():
        if messages:
            return messages.pop(0)
        await asyncio.sleep(0.05)
        return _heartbeat_message(110)

    mock_websocket.recv.side_effect = mock_recv
    mock_websocket.close = AsyncMock()
    height_tracker = HeightTracker()

    with (
        patch("layer_values_monitor.monitor.WS_STALL_TIMEOUT_SECONDS", 2.0),
        patch("layer_values_monitor.monitor.get_current_height", AsyncMock(return_value=None)),
        patch("layer_values_monitor.monitor.query_block_events", AsyncMock(return_value={"txs_results": []})),
    ):
        listener_task = asyncio.create_task(
            listen_to_websocket_events(uri, ["tm.event='NewBlock'"], event_queue, mock_logger, height_tracker)
        )
        await asyncio.sleep(1.5)
        mock_websocket.close.assert_not_awaited()
        assert height_tracker.last_observed_height == 110
        assert height_tracker.last_height == 0
        listener_task.cancel()
        try:
            await listener_task
        except asyncio.CancelledError:
            pass


@pytest.mark.asyncio
async def test_gap_check_ignores_blocks_from_before_the_subscription(
    mock_websockets_connect, mock_websocket, event_queue
):
    """Right after connecting, a report in a pre-subscription block is not a missed one."""
    ack = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}})
    messages = [ack]

    async def mock_recv():
        if messages:
            return messages.pop(0)
        await asyncio.sleep(0.05)
        return _heartbeat_message(110)  # tip never moves past the first heartbeat

    mock_websocket.recv.side_effect = mock_recv
    mock_websocket.close = AsyncMock()

    with (
        patch("layer_values_monitor.monitor.WS_STALL_TIMEOUT_SECONDS", 2.0),
        patch("layer_values_monitor.monitor.get_current_height", AsyncMock(return_value=None)),
        patch("layer_values_monitor.monitor.query_block_events", AsyncMock(return_value=_block_with_new_report())) as q,
    ):
        listener_task = asyncio.create_task(
            listen_to_websocket_events("test-server.com", ["tm.event='NewBlock'"], event_queue, mock_logger, HeightTracker())
        )
        await asyncio.sleep(1.5)
        q.assert_not_awaited()
        mock_websocket.close.assert_not_awaited()
        listener_task.cancel()
        try:
            await listener_task
        except asyncio.CancelledError:
            pass


@pytest.mark.asyncio
async def test_malformed_heartbeat_is_ignored_without_dropping_connection(
    mock_websockets_connect, mock_websocket, event_queue
):
    """A NewBlock frame without a usable header height must not close the socket or move the cursor."""
    ack = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}})

    def frame(value):
        return json.dumps({"result": {"data": {"type": "tendermint/event/NewBlock", "value": value}}})

    bad = [frame(None), frame({}), frame({"block": {"header": {"height": "abc"}}}), frame({"block": None})]
    mock_websocket.recv.side_effect = _drain_then_hang([ack, *bad, _heartbeat_message(7)])
    height_tracker = HeightTracker()
    listener_task = asyncio.create_task(
        listen_to_websocket_events("test-server.com", ["tm.event='NewBlock'"], event_queue, mock_logger, height_tracker)
    )
    await asyncio.sleep(0.1)

    assert height_tracker.last_observed_height == 7, "Frames after a malformed one must still be processed"
    assert event_queue.empty()
    assert mock_websockets_connect.call_count == 1, "Malformed frames must not force a reconnect"
    listener_task.cancel()
    try:
        await listener_task
    except asyncio.CancelledError:
        pass


@pytest.mark.asyncio
async def test_startup_catchup_replays_clamped_range_once(
    mock_websockets_connect, mock_websocket, event_queue
):
    """Fresh process: replay the last max_catchup_blocks blocks once, before connecting."""
    uri = "test-server.com"
    mock_websocket.recv.side_effect = websockets.ConnectionClosed(None, None)
    logger = MagicMock(spec=logging.Logger)
    tracker = HeightTracker(max_catchup_blocks=15)
    replayed = AsyncMock()

    with (
        patch("layer_values_monitor.monitor.get_current_height", AsyncMock(return_value=1000)),
        patch("layer_values_monitor.monitor.process_missed_blocks", replayed),
    ):
        listener_task = asyncio.create_task(
            listen_to_websocket_events(uri, ["tm.event='NewBlock'"], event_queue, logger, tracker)
        )
        # Let the first connection cycle fall into the retry phase, where the old inline
        # catch-up used to live; the second pass must find nothing left to replay.
        for _ in range(150):
            if any("retry phase" in str(call) for call in logger.info.call_args_list):
                break
            await asyncio.sleep(0.02)
        await asyncio.sleep(0.1)
        listener_task.cancel()
        try:
            await listener_task
        except asyncio.CancelledError:
            pass

    # Cursor 0 -> tip 1000 clamps to the last 15 blocks; replayed exactly once overall
    replayed.assert_awaited_once()
    assert replayed.await_args.args[:3] == (uri, 985, 999)
    assert tracker.last_height == 1000


@pytest.mark.asyncio
async def test_startup_catchup_skipped_when_height_unknown(
    mock_websockets_connect, mock_websocket, event_queue
):
    """Unreachable tip height at startup means no replay, but the connection still proceeds."""
    uri = "test-server.com"
    mock_websocket.recv.side_effect = websockets.ConnectionClosed(None, None)
    replayed = AsyncMock()

    with (
        patch("layer_values_monitor.monitor.get_current_height", AsyncMock(return_value=None)),
        patch("layer_values_monitor.monitor.process_missed_blocks", replayed),
    ):
        listener_task = asyncio.create_task(
            listen_to_websocket_events(uri, ["tm.event='NewBlock'"], event_queue, mock_logger, HeightTracker())
        )
        await asyncio.sleep(0.3)
        listener_task.cancel()
        try:
            await listener_task
        except asyncio.CancelledError:
            pass

    replayed.assert_not_awaited()
    mock_websockets_connect.assert_called()
