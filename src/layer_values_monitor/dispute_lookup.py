"""Read existing Layer disputes before submitting a bridge dispute."""

import asyncio
import base64
import json

from layer_values_monitor.custom_types import Msg

_CATEGORIES = {"1": "warning", "2": "minor", "3": "major"}


def _query_id(value: str) -> bytes:
    """Normalize both MicroReportStrings (hex) and older layerd bytes fields (base64)."""
    text = value.removeprefix("0x").removeprefix("0X")
    if len(text) != 64:
        raw = base64.b64decode(value, validate=True)
        if len(raw) == 32:
            return raw
        # An older binary against a newer node base64-encodes the hex text.
        text = raw.decode("ascii")
    decoded = bytes.fromhex(text)
    if len(decoded) != 32:
        raise ValueError("Invalid query ID in Layer dispute lookup")
    return decoded


def _matches(metadata: dict, dispute: Msg) -> bool:
    """Match the initial microreport and category used by Layer to select a dispute."""
    category = str(metadata["dispute_category"]).lower().removeprefix("dispute_category_")
    category = _CATEGORIES.get(category, category)
    if category not in _CATEGORIES.values():
        raise ValueError("Unknown dispute category")
    evidence = metadata["initial_evidence"]
    return (
        category == dispute.category
        and evidence["reporter"].lower() == dispute.reporter.lower()
        and _query_id(evidence["query_id"]) == _query_id(dispute.query_id)
        and int(evidence["meta_id"]) == int(dispute.meta_id)
    )


async def _dispute_page(binary_path: str, rpc: str, offset: int) -> dict:
    proc = await asyncio.create_subprocess_exec(
        binary_path,
        "query",
        "dispute",
        "disputes",
        "--node",
        rpc,
        "--output",
        "json",
        "--page-limit",
        "100",
        "--page-offset",
        str(offset),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, _ = await proc.communicate()
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    if proc.returncode != 0:
        raise RuntimeError(f"layerd dispute query exited with code {proc.returncode}")
    return json.loads(stdout)


async def find_existing_dispute(binary_path: str, rpc: str, dispute: Msg) -> str | None:
    """Return the matching dispute ID, or None only after a complete query.

    An expired unpaid dispute permits a new first round. Any other match must
    prevent an automatic proposal, which could pay for another voting round.
    Query errors propagate so the worker can defer the submission.
    """
    offset = 0
    total = 0
    latest_id = None
    seen_keys = set()
    async with asyncio.timeout(30):
        while True:
            page = await _dispute_page(binary_path, rpc, offset)
            pagination = page["pagination"]
            # Some nodes only report a total on the first page. Zero means unspecified.
            total = max(total, int(pagination.get("total", 0)))
            # layerd omits the repeated field for an empty store.
            entries = page.get("disputes", [])
            if not isinstance(entries, list):
                raise ValueError("Invalid Layer disputes page")
            for entry in entries:
                metadata = entry["metadata"]
                if _matches(metadata, dispute):
                    status = str(metadata.get("dispute_status", 0)).lower()
                    if status not in ("4", "failed", "dispute_status_failed"):
                        dispute_id = int(metadata["dispute_id"])
                        if latest_id is None or dispute_id > latest_id:
                            latest_id = dispute_id
            offset += len(entries)
            next_key = pagination.get("next_key", pagination.get("nextKey"))
            if not next_key:
                if offset < total:
                    raise ValueError("Incomplete Layer dispute list")
                return str(latest_id) if latest_id is not None else None
            if not entries or next_key in seen_keys:
                raise ValueError("Layer dispute pagination did not advance")
            seen_keys.add(next_key)
