"""Trusted value for TRBBridge query type."""

import asyncio
import logging
import math
import os
import time
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any, cast

from layer_values_monitor.evm_connections import (
    get_rpc_provider_count,
    get_web3_connection,
    invalidate_web3_connection,
    scrub_rpc_error,
)

from telliot_core.apps.telliot_config import TelliotConfig
from web3 import Web3
from web3.contract import Contract

if TYPE_CHECKING:
    from web3.types import BlockIdentifier

ZERO_ADDRESS = "0x" + "0" * 40

# Contract ABI for deposits mapping
# Based on: mapping(uint256 depositId => DepositDetails) public deposits;
# where DepositDetails(address sender, string layerRecipient, uint256 amount, uint256 tip, uint256 blockNumber)
DEPOSITS_ABI = [
    {
        "inputs": [{"name": "depositId", "type": "uint256"}],
        "name": "deposits",
        "outputs": [
            {"name": "sender", "type": "address"},
            {"name": "layerRecipient", "type": "string"},
            {"name": "amount", "type": "uint256"},
            {"name": "tip", "type": "uint256"},
            {"name": "blockNumber", "type": "uint256"},
        ],
        "stateMutability": "view",
        "type": "function",
    }
]


def trusted_dict(deposit: tuple) -> dict:
    """Render a fetch_deposit tuple as the dict shape stored in reported_json."""
    return {
        "eth_address": deposit[0],
        "layer_address": deposit[1],
        "amount": deposit[2],
        "tip": deposit[3],
    }


def zero_trusted_value() -> dict:
    """Return the dict a confirmed all-zeros deposits() struct compares as."""
    return {
        "eth_address": ZERO_ADDRESS,
        "layer_address": "",
        "amount": 0,
        "tip": 0,
    }


def is_zero_struct(deposit_details: tuple) -> bool:
    """Detect the all-zeros default of deposits(depositId) (not yet visible / nonexistent).

    A lagging node answers a real deposit with this struct, so it must NEVER be treated
    as a trusted value — it would "mismatch" a valid report.
    """
    sender, layer_recipient, amount, tip, block_number = deposit_details
    return str(sender).lower() == ZERO_ADDRESS and layer_recipient == "" and amount == 0 and tip == 0 and block_number == 0


def decode_query_data(query_data: str) -> int | None:
    """Decode TRBBridge queryData to extract deposit ID.

    Based on the example queryData with descriptors:
    {"type":"TRBBridge","arg1":"true","arg2":"1"}

    Args:
        query_data: Hex string of the query data

    Returns:
        Deposit ID as integer, or None if decoding fails

    """
    try:
        # Remove 0x prefix if present
        if query_data.startswith("0x"):
            query_data = query_data[2:]

        # Convert hex to bytes
        data_bytes = bytes.fromhex(query_data)

        # Based on the provided example, the queryData structure contains:
        # - Query type string "TRBBridge"
        # - Parameters including arg1="true" and arg2="1" (deposit ID)

        # The example shows arg2="1" which should be the deposit ID
        # From the hex data, we need to extract the deposit ID parameter
        # Looking at the pattern, the last 32 bytes should contain the deposit ID

        # Extract deposit ID from the last 32-byte word
        deposit_id = int.from_bytes(data_bytes[-32:], byteorder="big")

        return deposit_id
    except Exception as e:
        logging.error(f"Failed to decode TRBBridge queryData: {e}")
        return None


def decode_report_value(value_hex: str) -> tuple[str, str, int, int] | None:
    """Decode TRBBridge report value to extract deposit details.

    Based on the example value from encodeReport function:
    encodeReport(address _ethAddress, string calldata _layerAddress, uint256 _amount, uint256 _tip)

    Example:
    - _ethAddress: 0xAE7CFe4CF579Ec060f95d951bD5260A5A8c0dcDC
    - _layerAddress: "tellor168hv5trkskdwvxj2hzqdmch7r7l0prlnepslrz"
    - _amount: 1000000000000000000 (1 ETH in wei)
    - _tip: 100000000

    Args:
        value_hex: Hex string of the reported value

    Returns:
        Tuple of (eth_address, layer_address, amount, tip) or None if decoding fails

    """
    try:
        # Remove 0x prefix if present
        if value_hex.startswith("0x"):
            value_hex = value_hex[2:]

        # Convert hex to bytes
        value_bytes = bytes.fromhex(value_hex)

        # ABI decode the report value: (address, string, uint256, uint256)
        # Structure: address (32 bytes), string offset (32 bytes), amount (32 bytes), tip (32 bytes), string data

        # Extract address (bytes 0-32, but address is in the last 20 bytes)
        eth_address = "0x" + value_bytes[12:32].hex()

        # Extract string offset (bytes 32-64)
        string_offset = int.from_bytes(value_bytes[32:64], byteorder="big")

        # Extract amount (bytes 64-96)
        amount = int.from_bytes(value_bytes[64:96], byteorder="big")

        # Extract tip (bytes 96-128)
        tip = int.from_bytes(value_bytes[96:128], byteorder="big")

        # Extract layer address string
        # Get string length from the offset position
        string_length = int.from_bytes(value_bytes[string_offset : string_offset + 32], byteorder="big")
        # Get string data
        layer_address = value_bytes[string_offset + 32 : string_offset + 32 + string_length].decode("utf-8").rstrip("\x00")

        return eth_address.lower(), layer_address, amount, tip
    except Exception as e:
        logging.error(f"Failed to decode TRBBridge report value: {e}")
        return None


def _read_deposit_once(
    provider_builder: Callable[[int], Web3 | None],
    attempt: int,
    contract_address: str,
    deposit_id: int,
    finalized_after: float | None,
) -> tuple[str, Any]:
    """One synchronous attempt (blocking HTTP: run it via asyncio.to_thread).

    Returns ("ok", deposit_details) | ("too_old", None) | ("error", message).
    """
    try:
        w3 = provider_builder(attempt)
    except Exception as e:
        return "error", f"provider build failed: {e}"
    if w3 is None:
        return "error", "no RPC provider available"

    endpoint = getattr(w3.provider, "endpoint_uri", None)

    def describe(error: Exception) -> str:
        # HTTP errors (e.g. 429) quote the full URL, which usually contains the provider's API key.
        return scrub_rpc_error(error, endpoint) if isinstance(endpoint, str) else str(error)

    try:
        contract: Contract = w3.eth.contract(address=Web3.to_checksum_address(contract_address), abi=DEPOSITS_ABI)
        fn = contract.functions.deposits(deposit_id)
        try:
            if finalized_after is None:
                return "ok", fn.call()
            block = w3.eth.get_block("finalized")
            timestamp = block["timestamp"]
            if not isinstance(timestamp, int):
                return "error", f"finalized block has a non-integer timestamp: {timestamp!r}"
            if timestamp < finalized_after:
                return "too_old", None
            # Pin the read to that block's number so it cannot drift to a different head.
            return "ok", fn.call(block_identifier=cast("BlockIdentifier", block["number"]))
        except Exception as call_err:
            return "error", f"deposits() call failed: {describe(call_err)}"
    except Exception as e:
        return "error", f"unexpected error: {describe(e)}"


async def fetch_deposit(
    provider_builder: Callable[[int], Web3 | None],
    contract_address: str,
    deposit_id: int,
    *,
    finalized_after: float | None = None,
    first_attempt: int = 0,
    sanity: bool = True,
    max_attempts: int = 3,
    backoff_s: tuple[float, ...] = (2.0, 6.0),
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    logger: Any = None,
) -> tuple[tuple | None, str]:
    """Hardened deposits(depositId) read: retries, provider rotation, finality anchor, sanity check.

    Args:
        provider_builder: callable(attempt: int) -> Web3 | None. Called once per attempt (as
            first_attempt + i) so the caller can fail over to a different provider on retries.
        contract_address: TRBBridge contract address.
        deposit_id: deposit ID from the query data.
        finalized_after: unix time. When set, every attempt reads at the provider's finalized
            block, and only if that block is at least this recent; an older block is not a
            conclusive answer and the next provider is tried. There is no un-anchored fallback:
            a provider that rejects the finalized tag is a failed attempt.
        first_attempt: attempt number passed to provider_builder for the first try, so a
            second read can start at a different provider than the first.
        sanity: when True, an all-zeros struct returns error_kind "zero_struct" instead of
            being handed back as if it were a real record.
        max_attempts: number of provider attempts before giving up.
        backoff_s: delays applied *between* attempts (not after the last one).
        sleep: injectable awaitable sleep (tests pass an instant one).
        logger: logger instance.

    Returns:
        (deposit, error_kind) with deposit = (sender, layer_recipient, amount, tip) on success
        (None otherwise) and error_kind in {"ok", "zero_struct", "rpc_error", "not_final"}.
        "not_final": no attempt was conclusive and at least one provider's finalized block
        was older than finalized_after. A missing deposit reads as the zero struct, so it
        surfaces as "zero_struct", not a separate kind.

    """
    if logger is None:
        logger = logging.getLogger(__name__)

    last_error: str | None = None
    too_old = False
    for i in range(max_attempts):
        if i > 0:
            await sleep(backoff_s[min(i - 1, len(backoff_s) - 1)])

        # provider_builder, get_block and call are blocking HTTP: keep them off the event loop.
        outcome, payload = await asyncio.to_thread(
            _read_deposit_once, provider_builder, first_attempt + i, contract_address, deposit_id, finalized_after
        )
        if outcome == "error":
            last_error = payload
            logger.warning(f"deposit {deposit_id} attempt {i + 1}: {last_error}")
            continue
        if outcome == "too_old":
            too_old = True
            last_error = "finalized block older than the report"
            logger.warning(f"deposit {deposit_id} attempt {i + 1}: {last_error}")
            continue

        sender, layer_recipient, amount, tip, block_number = payload

        if sanity and is_zero_struct(payload):
            # Not a trusted value on a latest read (lagging node); conclusive on a finalized one.
            logger.warning(f"deposit {deposit_id}: zero-struct return, not treated as trusted value")
            return None, "zero_struct"

        logger.info(
            f"Retrieved deposit {deposit_id} - Sender: {sender}, Layer_Addr: {layer_recipient}, "
            f"Amount: {amount}, Tip: {tip}, Block Number: {block_number}"
        )
        return (str(sender).lower(), layer_recipient, int(amount), int(tip)), "ok"

    if too_old:
        # Expected for the first ~15 minutes after a mismatched report, so not an error.
        logger.info(f"deposit {deposit_id}: no provider has a finalized block newer than the report yet")
        return None, "not_final"
    logger.error(f"deposit {deposit_id}: all {max_attempts} fetch attempts failed (last: {last_error})")
    return None, "rpc_error"


def get_confirm_delay_s(default: float = 60.0) -> float:
    """Confirm-read delay from BRIDGE_CONFIRM_SECONDS (tests and callers may pass 0 directly)."""
    raw = os.getenv("BRIDGE_CONFIRM_SECONDS")
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw)
    except ValueError:
        value = float("nan")
    if not math.isfinite(value) or value < 0:
        logging.getLogger(__name__).warning(f"BRIDGE_CONFIRM_SECONDS={raw!r} is not a number >= 0; using {default}s")
        return default
    return value


async def get_bridge_verdict(
    provider_builder: Callable[[int], "Web3 | None"],
    contract_address: str,
    deposit_id: int,
    reported: dict,
    *,
    confirm: bool = True,
    confirm_delay_s: float | None = None,
    report_ts: float | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    logger: Any = None,
) -> tuple[str, dict | None]:
    """Shared verdict discipline for Tier 1 and the reconciler.

    First read is hardened (retry + provider rotation + zero-struct sanity). A match is an
    immediate "ok". With `confirm=True` (the reconciler), a zero struct or a mismatch waits
    `confirm_delay_s` then re-reads; the confirm result is the verdict. A confirm RPC loss
    stays "unavailable", and one that cannot reach a finalized block newer than the report is
    "pending". With `confirm=False` (Tier 1), a zero struct or a mismatch returns
    "pending" immediately so the report consumer is not held for the confirm delay.

    Returns:
        ("ok", trusted) | ("bad", trusted) | ("pending", observed) | ("unavailable", None)

    A confirmed zero struct is "bad" with the zero-address dict (amount 0, tip 0,
    empty recipient), not a missing trusted value. A pending zero struct uses that same dict.

    """
    if logger is None:
        logger = logging.getLogger(__name__)
    if confirm_delay_s is None:
        confirm_delay_s = get_confirm_delay_s()
    entered = time.time()

    deposit, kind = await fetch_deposit(
        provider_builder, contract_address, deposit_id, sanity=True, sleep=sleep, logger=logger
    )

    if kind != "ok" or deposit is None:
        if kind == "ok":  # unreachable today (fetch pairs "ok" with a tuple); belt for future changes
            kind = "rpc_error"
        if kind == "rpc_error":
            return "unavailable", None
    else:
        if trusted_dict(deposit) == reported:
            return "ok", trusted_dict(deposit)

    # zero struct or mismatch
    observed = trusted_dict(deposit) if deposit is not None else zero_trusted_value()
    if not confirm:
        return "pending", observed

    # A lagging provider can read zero seconds after the deposit landed; the re-read is the guard.
    await sleep(confirm_delay_s)
    # An honest report can only describe a deposit that existed before it, so finalized state at or
    # after the report time settles it, even with one provider. No report_ts: use now (conservative).
    # Start with a backup but allow a full rotation back to the primary. The fast
    # first read retains its usual retry budget even with a long list of providers.
    count = getattr(provider_builder, "rpc_provider_count", 1)
    deposit2, kind2 = await fetch_deposit(
        provider_builder,
        contract_address,
        deposit_id,
        finalized_after=entered if report_ts is None else report_ts,
        first_attempt=1,
        max_attempts=max(3, count) if isinstance(count, int) else 3,
        sleep=sleep,
        sanity=True,
        logger=logger,
    )

    if kind2 == "rpc_error":
        return "unavailable", None
    if kind2 == "not_final":
        return "pending", observed
    if kind2 == "zero_struct":
        return "bad", zero_trusted_value()
    trusted2 = trusted_dict(deposit2)
    if trusted2 == reported:
        return "ok", trusted2
    return "bad", trusted2 or observed


def make_provider_builder(chain_id: int, rpc_url: str | None = None, logger: Any = None) -> Callable[[int], Web3]:
    """Build the stream/reconciler provider factory with failover + TelliotConfig fallback.

    attempt > 0 invalidates the cached connection (a dead primary must not latch) and asks
    the connection manager to rotate to a different URL from EVM_RPC_URLS[_<chain_id>].
    """
    if logger is None:
        logger = logging.getLogger(__name__)

    def provider_builder(attempt: int = 0) -> Web3:
        if attempt > 0:
            invalidate_web3_connection(chain_id)
        w3 = get_web3_connection(chain_id, custom_rpc_url=rpc_url, required=False, attempt=attempt)
        if w3 is None:
            logger.info(f"Falling back to TelliotConfig for chain {chain_id}")
            cfg = TelliotConfig()
            cfg.main.chain_id = chain_id
            endpoint = cfg.get_endpoint()
            endpoint.connect()
            return endpoint.web3
        return w3

    provider_builder.rpc_provider_count = get_rpc_provider_count(chain_id, rpc_url)  # type: ignore[attr-defined]
    return provider_builder
