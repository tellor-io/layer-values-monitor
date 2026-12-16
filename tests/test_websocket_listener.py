import asyncio
import json
import logging
from unittest.mock import AsyncMock, MagicMock, patch

from layer_values_monitor import monitor as monitor_module
from layer_values_monitor.catchup import HeightTracker
from layer_values_monitor.monitor import (
    WS_MAX_MESSAGE_BYTES,
    WS_PING_INTERVAL_SECONDS,
    WS_PING_TIMEOUT_SECONDS,
    WebSocketSubscriptionError,
    _replay_missed_blocks,
    _subscribe_to_queries,
    listen_to_websocket_events,
)

import pytest
import websockets
from test_queue_handler import _report_event

mock_logger = MagicMock(spec=logging.Logger)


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


@pytest.mark.asyncio
async def test_buffered_subscription_event_survives_failed_handshake(event_queue):
    """An event received before a later subscription rejection is not discarded."""
    websocket = AsyncMock()
    event = _report_event(105, "qid", "1", "reporter", "hash105")
    websocket.recv.side_effect = [
        json.dumps({"id": 1, **event}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "error": {"message": "invalid query"}}),
    ]
    logger = MagicMock(spec=logging.Logger)

    with pytest.raises(WebSocketSubscriptionError):
        await _subscribe_to_queries(websocket, ["valid", "invalid"], event_queue, logger, max_attempts=1)

    assert event_queue.get_nowait() == {"id": 1, **event}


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
async def test_newblock_heartbeat_updates_tracker_without_queueing(mock_websockets_connect, mock_websocket, event_queue):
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
async def test_stall_watchdog_holds_when_chain_height_not_advancing(mock_websockets_connect, mock_websocket, event_queue):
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
async def test_stall_watchdog_probe_failure_keeps_connection(mock_websockets_connect, mock_websocket, event_queue):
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
async def test_partial_wedge_reconnects_when_gap_block_has_a_report(mock_websockets_connect, mock_websocket, event_queue):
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
async def test_partial_wedge_holds_when_gap_block_has_no_report(mock_websockets_connect, mock_websocket, event_queue):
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
async def test_gap_check_ignores_blocks_from_before_the_subscription(mock_websockets_connect, mock_websocket, event_queue):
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


class _Connection:
    """Async context manager standing in for websockets.connect(...)."""

    def __init__(self, ws):
        self.ws = ws

    async def __aenter__(self):
        return self.ws

    async def __aexit__(self, *exc):
        return False


def _ack(query_id=1) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": query_id, "result": {}})


def _make_ws(messages: list, events: list | None = None):
    """Mock socket: replays messages, then hangs; records subscribe sends in `events`."""
    ws = AsyncMock()
    ws.recv.side_effect = _drain_then_hang(messages)

    async def send(_msg):
        if events is not None:
            events.append("subscribe")

    ws.send.side_effect = send
    return ws


_REAL_SLEEP = asyncio.sleep


async def _fast_sleep(delay):
    """Skip backoff delays but keep the 'hang forever' sleeps real."""
    await _REAL_SLEEP(delay if delay >= 3600 else 0)


async def _stop(task):
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass


def _live_frame(height: int) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"events": {"tx.height": [str(height)]}}})


async def _capture_replay_start(monkeypatch, sockets, tracker: HeightTracker) -> tuple[int, int]:
    """Run the listener until its first catch-up replay and return that range."""
    logger = MagicMock()
    raw_queue = asyncio.Queue()
    replay_range = asyncio.get_running_loop().create_future()

    async def replay(uri, start, end, q, replay_logger):
        replay_range.set_result((start, end))

    contexts = [_Connection(socket) for socket in sockets]
    monkeypatch.setattr(websockets, "connect", MagicMock(side_effect=contexts))
    monkeypatch.setattr(monitor_module, "WS_STALL_TIMEOUT_SECONDS", 2.0)
    monkeypatch.setattr(monitor_module, "get_current_height", AsyncMock(return_value=106))
    monkeypatch.setattr(monitor_module, "send_catchup_alert", AsyncMock())
    monkeypatch.setattr(monitor_module, "process_missed_blocks", replay)

    listener = asyncio.create_task(listen_to_websocket_events("test.invalid", ["a", "b"], raw_queue, logger, tracker))
    consumer = asyncio.create_task(monitor_module.raw_data_queue_handler(raw_queue, asyncio.Queue(), None, logger, tracker))
    try:
        return await asyncio.wait_for(replay_range, 6)
    finally:
        listener.cancel()
        consumer.cancel()
        await asyncio.gather(listener, consumer, return_exceptions=True)


@pytest.mark.asyncio
async def test_subscription_events_do_not_advance_replay_cursor(monkeypatch):
    """An event used as a subscription acknowledgement is replayed after the cursor check."""
    tracker = HeightTracker()
    tracker.update(100)
    event = _report_event(105, "qid", "1", "reporter", "hash105")
    frames = iter([json.dumps({"id": 1, **event}), _ack(2)])

    async def recv():
        await asyncio.sleep(0.02)
        return next(frames)

    socket = AsyncMock()
    socket.recv.side_effect = recv

    assert await _capture_replay_start(monkeypatch, [socket], tracker) == (100, 106)


@pytest.mark.asyncio
async def test_connection_closed_during_subscription_preserves_early_event(monkeypatch, event_queue):
    tracker = HeightTracker()
    tracker.update(100)
    early = _live_frame(105)
    ws = AsyncMock()
    ws.recv.side_effect = [early, websockets.ConnectionClosed(None, None)]
    monkeypatch.setattr(websockets, "connect", MagicMock(return_value=_Connection(ws)))
    task = asyncio.create_task(listen_to_websocket_events("h", ["a", "b"], event_queue, mock_logger, tracker))
    try:
        assert await asyncio.wait_for(event_queue.get(), 0.5) == json.loads(early)
    finally:
        await _stop(task)
    tracker.update(105)
    assert tracker.get_missed_range(106) == (100, 106)


@pytest.mark.asyncio
async def test_heartbeat_ack_is_observed_and_kept_out_of_report_queue(monkeypatch, event_queue):
    tracker = HeightTracker()
    ws = _make_ws([_heartbeat_message(103), _live_frame(104)])
    monkeypatch.setattr(websockets, "connect", MagicMock(return_value=_Connection(ws)))
    task = asyncio.create_task(listen_to_websocket_events("h", ["a"], event_queue, mock_logger, tracker))
    try:
        assert await asyncio.wait_for(event_queue.get(), 0.5) == json.loads(_live_frame(104))
        assert tracker.last_observed_height == 103
    finally:
        await _stop(task)


@pytest.mark.asyncio
async def test_watchdog_detected_report_is_replayed_when_no_report_was_seen(monkeypatch):
    """Heartbeat-only progress must not make a watchdog-detected report ineligible for replay."""
    tracker = HeightTracker()
    closed = asyncio.Event()
    socket = AsyncMock()
    frames = iter([_ack(), _ack(2), _heartbeat_message(100), _heartbeat_message(105)])

    async def recv():
        frame = next(frames, None)
        if frame:
            return frame
        await closed.wait()
        raise websockets.ConnectionClosed(None, None)

    async def events(uri, height, logger):
        assert height == 103
        return {"txs_results": [{"events": [{"type": "new_report"}]}]}

    socket.recv.side_effect = recv
    socket.close.side_effect = closed.set
    reconnect = AsyncMock()
    reconnect.recv.side_effect = [_ack(), _ack(2), asyncio.CancelledError()]

    monkeypatch.setattr(monitor_module, "query_block_events", events)
    start, end = await _capture_replay_start(monkeypatch, [socket, reconnect], tracker)
    assert start <= 103 <= end


@pytest.mark.asyncio
async def test_incomplete_replay_keeps_cursor_for_a_later_retry():
    """A partial catch-up must not mark unchecked heights as delivered."""
    tracker = HeightTracker()
    tracker.update(100)
    with (
        patch("layer_values_monitor.monitor.get_current_height", AsyncMock(return_value=105)),
        patch("layer_values_monitor.monitor.process_missed_blocks", AsyncMock(return_value=False)),
    ):
        await _replay_missed_blocks("test.invalid", asyncio.Queue(), MagicMock(), tracker)
    assert tracker.last_height == 100
    tracker.update(106)  # later live traffic cannot erase the gap
    assert tracker.get_missed_range(107) == (100, 107)


@pytest.mark.asyncio
async def test_catchup_runs_after_subscribe_even_when_node_was_down_for_several_attempts(event_queue):
    """Reconnect attempts fail (node down); once up, the gap is replayed from the cursor, including it."""
    order: list = []
    attempts = {"n": 0}

    def connect(*args, **kwargs):
        attempts["n"] += 1
        if attempts["n"] <= 4:
            raise ConnectionRefusedError("node down")
        return _Connection(_make_ws([_ack(), _live_frame(106)], order))

    async def fake_replay(uri, start, end, q, logger):
        order.append(("replay", start, end))
        await q.put({"replayed": (start, end)})

    tracker = HeightTracker()
    tracker.update(100)
    real_sleep = _REAL_SLEEP
    with (
        patch("websockets.connect", connect),
        patch("asyncio.sleep", _fast_sleep),
        patch("layer_values_monitor.monitor.get_current_height", AsyncMock(return_value=105)),
        patch("layer_values_monitor.monitor.process_missed_blocks", fake_replay),
    ):
        task = asyncio.create_task(listen_to_websocket_events("h", ["q"], event_queue, mock_logger, tracker))
        for _ in range(100):
            await real_sleep(0.01)
            if event_queue.qsize() >= 2:
                break
        await _stop(task)

    assert attempts["n"] == 5
    assert order == ["subscribe", ("replay", 100, 105)], "Replay includes the cursor and tip, after subscribing"
    first, second = event_queue.get_nowait(), event_queue.get_nowait()
    assert first == {"replayed": (100, 105)}, "Replayed frames must precede live frames"
    assert second["result"]["events"]["tx.height"] == ["106"]


@pytest.mark.asyncio
async def test_block_produced_between_disconnect_and_resubscription_is_replayed(event_queue):
    """Each connection replays up to the tip seen after ITS subscription, so the in-between block is covered."""
    order: list = []
    sockets = [
        _make_ws([_ack(), websockets.ConnectionClosed(None, None)], order),
        _make_ws([_ack()], order),
    ]

    async def fake_replay(uri, start, end, q, logger):
        order.append(("replay", start, end))

    tracker = HeightTracker()
    tracker.update(100)
    real_sleep = _REAL_SLEEP
    with (
        patch("websockets.connect", MagicMock(side_effect=[_Connection(ws) for ws in sockets])),
        patch("asyncio.sleep", _fast_sleep),
        patch("layer_values_monitor.monitor.get_current_height", AsyncMock(side_effect=[100, 103])),
        patch("layer_values_monitor.monitor.process_missed_blocks", fake_replay),
    ):
        task = asyncio.create_task(listen_to_websocket_events("h", ["q"], event_queue, mock_logger, tracker))
        for _ in range(100):
            await real_sleep(0.01)
            if len(order) >= 4:
                break
        await _stop(task)

    assert order == ["subscribe", ("replay", 100, 100), "subscribe", ("replay", 100, 103)]


@pytest.mark.asyncio
async def test_first_ever_connection_replays_nothing(event_queue):
    replay = AsyncMock()
    probe = AsyncMock(return_value=500)
    with (
        patch("websockets.connect", MagicMock(return_value=_Connection(_make_ws([_ack()])))),
        patch("layer_values_monitor.monitor.get_current_height", probe),
        patch("layer_values_monitor.monitor.process_missed_blocks", replay),
    ):
        task = asyncio.create_task(listen_to_websocket_events("h", ["q"], event_queue, mock_logger, HeightTracker()))
        await asyncio.sleep(0.1)
        await _stop(task)
    replay.assert_not_awaited()


@pytest.mark.asyncio
async def test_catchup_failure_keeps_connection_and_live_frames(event_queue):
    logger = MagicMock(spec=logging.Logger)
    tracker = HeightTracker()
    tracker.update(100)
    connect = MagicMock(return_value=_Connection(_make_ws([_ack(), _live_frame(106)])))
    with (
        patch("websockets.connect", connect),
        patch("layer_values_monitor.monitor.get_current_height", AsyncMock(return_value=105)),
        patch("layer_values_monitor.monitor.process_missed_blocks", AsyncMock(side_effect=RuntimeError("boom"))),
    ):
        task = asyncio.create_task(listen_to_websocket_events("h", ["q"], event_queue, logger, tracker))
        await asyncio.sleep(0.1)
        await _stop(task)
    assert connect.call_count == 1
    assert event_queue.qsize() == 1
    assert any("cursor 100" in str(c) for c in logger.error.call_args_list)


@pytest.mark.asyncio
async def test_height_probe_is_retried_then_logged_with_cursor(event_queue):
    logger = MagicMock(spec=logging.Logger)
    tracker = HeightTracker()
    tracker.update(100)
    probe = AsyncMock(return_value=None)
    replay = AsyncMock()
    with (
        patch("websockets.connect", MagicMock(return_value=_Connection(_make_ws([_ack()])))),
        patch("layer_values_monitor.monitor.CATCHUP_HEIGHT_PROBE_DELAY_SECONDS", 0),
        patch("layer_values_monitor.monitor.get_current_height", probe),
        patch("layer_values_monitor.monitor.process_missed_blocks", replay),
    ):
        task = asyncio.create_task(listen_to_websocket_events("h", ["q"], event_queue, logger, tracker))
        await asyncio.sleep(0.1)
        await _stop(task)
    assert probe.await_count == 3
    replay.assert_not_awaited()
    assert any("100" in str(c) for c in logger.error.call_args_list)

    # A probe that succeeds on a later try still replays
    probe2 = AsyncMock(side_effect=[None, 104])
    replay2 = AsyncMock()
    with (
        patch("websockets.connect", MagicMock(return_value=_Connection(_make_ws([_ack()])))),
        patch("layer_values_monitor.monitor.CATCHUP_HEIGHT_PROBE_DELAY_SECONDS", 0),
        patch("layer_values_monitor.monitor.get_current_height", probe2),
        patch("layer_values_monitor.monitor.process_missed_blocks", replay2),
    ):
        task = asyncio.create_task(listen_to_websocket_events("h", ["q"], event_queue, logger, tracker))
        await asyncio.sleep(0.1)
        await _stop(task)
    replay2.assert_awaited_once()
    assert replay2.await_args.args[1:3] == (100, 104)


@pytest.mark.asyncio
async def test_catchup_limit_sends_one_alert_with_skipped_range(event_queue):
    tracker = HeightTracker(max_catchup_blocks=15)
    tracker.update(100)
    alert = AsyncMock()
    replay = AsyncMock()
    with (
        patch("websockets.connect", MagicMock(return_value=_Connection(_make_ws([_ack()])))),
        patch("layer_values_monitor.monitor.get_current_height", AsyncMock(return_value=200)),
        patch("layer_values_monitor.monitor.process_missed_blocks", replay),
        patch("layer_values_monitor.monitor.send_catchup_alert", alert),
    ):
        task = asyncio.create_task(listen_to_websocket_events("h", ["q"], event_queue, mock_logger, tracker))
        await asyncio.sleep(0.1)
        await _stop(task)
    assert replay.await_args.args[1:3] == (186, 200)
    alert.assert_awaited_once()
    assert "100-185" in alert.await_args.args[0]


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["no height", "replay raises"])
async def test_unrecovered_gap_is_alerted(event_queue, failure):
    """Live frames move the cursor past the gap, so a failed catch-up must reach the operator."""
    tracker = HeightTracker()
    tracker.update(100)
    alert = MagicMock()
    with (
        patch("layer_values_monitor.catchup.generic_alert", alert),
        patch("layer_values_monitor.monitor.CATCHUP_HEIGHT_PROBE_DELAY_SECONDS", 0),
        patch(
            "layer_values_monitor.monitor.get_current_height",
            AsyncMock(return_value=None if failure == "no height" else 105),
        ),
        patch("layer_values_monitor.monitor.process_missed_blocks", AsyncMock(side_effect=RuntimeError("boom"))),
    ):
        await _replay_missed_blocks("h", event_queue, mock_logger, tracker)
    alert.assert_called_once()
    assert "100" in alert.call_args.args[0]


@pytest.mark.asyncio
async def test_outage_before_the_first_report_is_replayed_from_the_last_heartbeat(event_queue):
    tracker = HeightTracker()
    tracker.observe(100)
    replay = AsyncMock()
    with (
        patch("layer_values_monitor.monitor.get_current_height", AsyncMock(return_value=104)),
        patch("layer_values_monitor.monitor.process_missed_blocks", replay),
    ):
        await _replay_missed_blocks("h", event_queue, mock_logger, tracker)
    assert replay.await_args.args[1:3] == (100, 104)
