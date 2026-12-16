"""Layer values monitor."""

import argparse
import asyncio
import logging
import os
import signal
from functools import wraps
from pathlib import Path
from typing import Any

from layer_values_monitor.bridge_networks import (
    BRIDGE_CONTRACT_ENVS,
    bridge_chain_id_source,
    resolve_bridge_chain_id,
    resolve_contract_address,
    validate_bridge_rpc,
)
from layer_values_monitor.bridge_reconciler import bridge_reconcile_loop
from layer_values_monitor.catchup import HeightTracker
from layer_values_monitor.config_watcher import ConfigWatcher, watch_config
from layer_values_monitor.custom_types import PowerThresholds
from layer_values_monitor.dispute import process_disputes
from layer_values_monitor.evm_connections import validate_rpc_connection
from layer_values_monitor.logger import console_logger, logger
from layer_values_monitor.monitor import (
    agg_reports_queue_handler,
    listen_to_websocket_events,
    new_reports_queue_handler,
    raw_data_queue_handler,
)
from layer_values_monitor.saga_contract import create_saga_contract_manager
from layer_values_monitor.telliot_feeds import get_price_cache, initialize_cache_with_config, run_cache_refresh_loop

from dotenv import load_dotenv
from telliot_core.apps.telliot_config import TelliotConfig

for logger_name in logging.root.manager.loggerDict:
    if logger_name.startswith("telliot_feeds"):
        logging.getLogger(logger_name).setLevel(logging.CRITICAL)


def async_run(f: Any) -> Any:
    """Wrap an async function to be called synchronously and handle keyboard interrupts."""

    @wraps(f)
    def wrapper(*args, **kwargs):  # noqa: ANN202
        try:
            return asyncio.run(f(*args, **kwargs))
        except KeyboardInterrupt:
            console_logger.info("Exiting...")

    return wrapper


@async_run
async def start() -> None:
    """Start layer values monitor."""
    console_logger.info("🚀 Layer Values Monitor - Initializing...")

    loaded = load_dotenv(override=True)
    if not loaded:
        raise ValueError("Failed to load environment variables")

    uri = os.getenv("URI")
    if uri is None:
        raise ValueError("URI not found in environment variables")
    chain_id = os.getenv("CHAIN_ID")
    if chain_id is None:
        raise ValueError("CHAIN_ID not found in environment variables")
    console_logger.info(f"✅ Chain ID: {chain_id}")
    parser = argparse.ArgumentParser(description="Start values monitor")
    parser.add_argument(
        "binary_path",
        type=str,
        nargs="?",
        default=os.getenv("LAYER_BINARY_PATH"),
        help="Path to the Layer binary executable (can be set via LAYER_BINARY_PATH env var)",
    )
    parser.add_argument(
        "key_name",
        type=str,
        nargs="?",
        default=os.getenv("LAYER_KEY_NAME"),
        help="Name of the key to use for transactions (can be set via LAYER_KEY_NAME env var)",
    )
    parser.add_argument(
        "keyring_backend",
        type=str,
        nargs="?",
        default=os.getenv("LAYER_KEYRING_BACKEND"),
        help="Keyring backend (can be set via LAYER_KEYRING_BACKEND env var)",
    )
    parser.add_argument(
        "keyring_dir",
        type=str,
        nargs="?",
        default=os.getenv("LAYER_KEYRING_DIR"),
        help="Keyring directory (can be set via LAYER_KEYRING_DIR env var)",
    )
    parser.add_argument(
        "--enable-saga-guard", action="store_true", help="Enable Saga aggregate report monitoring and contract pausing"
    )
    parser.add_argument(
        "--check-interval",
        type=int,
        default=None,
        help="Override the default trusted value check interval in seconds (default: 180s from config.toml)",
    )
    args = parser.parse_args()

    # Validate required arguments are provided either via env vars or command line
    if not args.binary_path:
        raise ValueError("binary_path is required (set LAYER_BINARY_PATH env var or provide as argument)")
    if not args.key_name:
        raise ValueError("key_name is required (set LAYER_KEY_NAME env var or provide as argument)")
    if not args.keyring_backend:
        raise ValueError("keyring_backend is required (set LAYER_KEYRING_BACKEND env var or provide as argument)")
    if not args.keyring_dir:
        raise ValueError("keyring_dir is required (set LAYER_KEYRING_DIR env var or provide as argument)")

    # Validate binary path exists and is executable
    binary_path = Path(args.binary_path).expanduser().resolve()
    if not binary_path.exists():
        raise ValueError(f"Layer binary not found at: {binary_path}")
    if not os.access(binary_path, os.X_OK):
        raise ValueError(f"Layer binary not executable: {binary_path}")
    console_logger.info(f"✅ Layer binary executable: {binary_path}")

    # Validate keyring directory exists
    keyring_dir = Path(args.keyring_dir).expanduser().resolve()
    if not keyring_dir.exists():
        raise ValueError(f"Keyring directory not found: {keyring_dir}")
    console_logger.info(f"✅ Keyring dir exists: {keyring_dir}")

    # Test RPC connectivity
    import aiohttp

    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(f"http://{uri}/health", timeout=aiohttp.ClientTimeout(total=5)) as response:
                if response.status == 200:
                    console_logger.info(f"✅ RPC endpoint healthy: http://{uri}")
    except Exception as e:
        console_logger.warning(f"⚠️ RPC check failed: {e}")

    # Validate Saga environment variables if Saga guard is enabled
    power_thresholds = None
    saga_contract_manager = None
    if args.enable_saga_guard:
        console_logger.info("🛡️ Saga Guard mode enabled")

        # Set aggregate report power thresholds
        immediate_threshold = float(os.getenv("SAGA_IMMEDIATE_PAUSE_THRESHOLD", "0.66666666666"))
        delayed_threshold = float(os.getenv("SAGA_DELAYED_PAUSE_THRESHOLD", "0.3333333333"))

        power_thresholds = PowerThresholds(
            immediate_pause_threshold=immediate_threshold, delayed_pause_threshold=delayed_threshold
        )

        # Validate Saga RPC URLs and private key
        saga_rpc_urls = os.getenv("SAGA_RPC_URLS")
        saga_private_key = os.getenv("SAGA_PRIVATE_KEY")

        if not saga_rpc_urls:
            raise ValueError("SAGA_RPC_URLS environment variable is required when using --enable-saga-guard")
        if not saga_private_key:
            raise ValueError("SAGA_PRIVATE_KEY environment variable is required when using --enable-saga-guard")

        # Validate Saga RPC URL connectivity (test primary URL)
        primary_saga_url = saga_rpc_urls.split(",")[0].strip()
        is_valid, error_msg, saga_chain_id = validate_rpc_connection(primary_saga_url, "Saga", logger)
        if not is_valid:
            console_logger.warning(f"⚠️ Saga RPC failed: {error_msg}")
        else:
            console_logger.info(f"✅ Saga RPC connected: chain_id={saga_chain_id}")

        saga_contract_manager = create_saga_contract_manager(logger)
        if not saga_contract_manager:
            console_logger.warning("⚠️ Saga contract manager failed to initialize")

    # Initialize config watcher
    config_path = Path(__file__).resolve().parents[2] / "config.toml"
    logger.debug(f"CONFIG DEBUG: Initializing ConfigWatcher with path: {config_path}")
    config_watcher = ConfigWatcher(config_path)
    logger.debug("CONFIG DEBUG: Config watcher initialized")

    # Initialize price cache with config (for per-query TTL support)
    initialize_cache_with_config(config_watcher)

    # Override check interval if provided via command line
    if args.check_interval is not None:
        from layer_values_monitor.telliot_feeds import set_cache_ttl

        set_cache_ttl(float(args.check_interval))
        console_logger.info(f"✅ Check interval override: {args.check_interval}s")
    else:
        console_logger.info(f"✅ Check interval: {config_watcher.get_check_interval()}s (from config)")

    # Log config summary (debug only)
    logger.debug("CONFIG DEBUG: Config summary:")
    logger.debug(f"CONFIG DEBUG: - Global defaults: {len(config_watcher.global_defaults)} metric types")
    logger.debug(f"CONFIG DEBUG: - Query types: {list(config_watcher.query_types.keys())}")
    logger.debug(f"CONFIG DEBUG: - Query configs: {list(config_watcher.query_configs.keys())}")

    # Test config methods (debug only)
    logger.debug("CONFIG DEBUG: Testing config methods...")
    test_query_types = ["SpotPrice", "TRBBridge", "TRBBridgeV2", "EVMCall", "UnknownType"]
    for query_type in test_query_types:
        is_supported = config_watcher.is_supported_query_type(query_type)
        logger.debug(f"CONFIG DEBUG: - is_supported_query_type('{query_type}'): {is_supported}")
        if is_supported:
            query_type_info = config_watcher.get_query_type_info(query_type)
            logger.debug(f"CONFIG DEBUG:   - get_query_type_info('{query_type}'): {query_type_info}")

    # Terminal summary of config
    supported_types = list(config_watcher.query_types.keys())
    console_logger.info(f"✅ Monitoring {len(supported_types)} query types: {', '.join(supported_types)}")

    # Bridge config summary: env override or built-in default per query version (bridge_networks)
    if any(config_watcher.is_supported_query_type(t) for t in ("TRBBridge", "TRBBridgeV2")):
        for env_name in BRIDGE_CONTRACT_ENVS:
            resolved = resolve_contract_address(env_name, logger=logger)
            source = "env override" if os.getenv(env_name) else ("built-in default" if resolved else "MISSING")
            console_logger.info(f"🌉 Bridge contract {env_name}: {resolved} ({source})")
        evm_chain = resolve_bridge_chain_id(logger=logger)
        console_logger.info(f"🌉 Bridge EVM chain ID: {evm_chain} ({bridge_chain_id_source()})")
        # Fatal if a configured bridge RPC answers a different chain: wrong-chain reads
        # could produce a wrong trusted value (startup is the last cheap place to refuse).
        validate_bridge_rpc(logger=logger)

    # Bounded queues to prevent memory exhaustion
    raw_data_queue = asyncio.Queue(maxsize=1000)  # Raw WebSocket events
    agg_reports_queue = asyncio.Queue(maxsize=500)  # Aggregate reports for Saga Guard
    new_reports_queue = asyncio.Queue(maxsize=200)  # Batched new reports
    disputes_queue = asyncio.Queue(maxsize=100)  # Dispute submissions
    logger.info("Message queues initialized")

    # TelliotConfig is used for fetching trusted values from telliot-feeds
    cfg = TelliotConfig()
    cfg.main.chain_id = 1
    console_logger.info("✅ TelliotConfig initialized")

    # Height tracker for missed block detection
    max_catchup_blocks = int(os.getenv("MAX_CATCHUP_BLOCKS", "15"))
    height_tracker = HeightTracker(max_catchup_blocks=max_catchup_blocks, chain_id=chain_id)

    console_logger.info(f"✅ Catch-up: max {max_catchup_blocks} blocks")

    # Initialize row counter for CSV file management
    from layer_values_monitor.utils import initialize_row_counter

    initialize_row_counter()

    # Build list of queries to subscribe to
    # The NewBlock subscription is a per-block heartbeat: the stall watchdog
    # in listen_to_websocket_events uses message silence plus chain height
    # to detect a wedged event bus that never closes the socket.
    queries = ["new_report.reporter_power > 0", "tm.event='NewBlock'"]

    # Add aggregate report query if Saga guard is enabled
    if args.enable_saga_guard:
        queries.append("aggregate_report.aggregate_power > 0")

    console_logger.info(f"📡 WebSocket subscriptions: {len(queries)} ({', '.join(queries)})")

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    signals = (signal.SIGINT, signal.SIGTERM) if os.name == "posix" else ()
    for sig in signals:
        loop.add_signal_handler(sig, stop.set)

    async with asyncio.TaskGroup() as workers:
        spawn = workers.create_task
        listener = spawn(listen_to_websocket_events(uri, queries, raw_data_queue, logger, height_tracker))
        raw = spawn(
            raw_data_queue_handler(
                raw_data_queue,
                new_reports_queue,
                agg_reports_queue if args.enable_saga_guard else None,
                logger,
                height_tracker,
            )
        )
        reports = spawn(new_reports_queue_handler(new_reports_queue, disputes_queue, config_watcher, logger, height_tracker))
        disputer = spawn(
            process_disputes(
                disputes_q=disputes_queue,
                binary_path=args.binary_path,
                key_name=args.key_name,
                kb=args.keyring_backend,
                kdir=args.keyring_dir,
                rpc=f"http://{uri}",
                chain_id=chain_id,
                payfrom_bond=os.getenv("PAYFROM_BOND", "").lower() in ("true", "1", "yes"),
                logger=logger,
            )
        )
        watcher = spawn(watch_config(config_watcher))
        refresh = spawn(run_cache_refresh_loop(get_price_cache(), logger))
        reconciler = spawn(bridge_reconcile_loop(disputes_queue, config_watcher, logger))
        background = [reports, watcher, refresh]
        if args.enable_saga_guard:
            background.append(
                spawn(
                    agg_reports_queue_handler(
                        agg_reports_queue, config_watcher, logger, saga_contract_manager, uri, power_thresholds
                    )
                )
            )

        try:
            await stop.wait()
        finally:
            for sig in signals:
                loop.remove_signal_handler(sig)  # A second signal can interrupt a slow drain.

        # Stop producers first. The sentinels follow everything already accepted by each queue.
        console_logger.info("Shutting down, draining pending reports")
        listener.cancel()
        reconciler.cancel()
        await asyncio.gather(listener, reconciler, return_exceptions=True)
        await raw_data_queue.put(None)
        await raw
        await new_reports_queue.join()
        await agg_reports_queue.join()
        await disputes_queue.put(None)
        await disputer
        for task in background:
            task.cancel()


if __name__ == "__main__":
    start()
