"""Durable delivery of bridge ledger alerts.

Bridge verdicts are committed before Discord is contacted.  The ledger keeps the
description and details payload for every alert until a send completes successfully,
so a transient webhook outage cannot lose an operator notification.
"""

import asyncio
import json
import logging
from collections.abc import Callable

from layer_values_monitor.bridge_ledger import BridgeLedger


async def flush_bridge_alerts(
    ledger: BridgeLedger,
    send: Callable[[str, dict], None],
    logger: logging.Logger,
    *,
    row_id: int | None = None,
) -> None:
    """Deliver all currently pending bridge alerts, acknowledging successes only.

    A failure for one row is logged and does not prevent later rows from being attempted.
    ``row_id`` limits a prompt flush to alerts staged for one report while retaining the
    same three-argument API for the regular reconciler pass.
    """
    try:
        pending = ledger.pending_alerts(row_id=row_id)
    except Exception as exc:
        logger.error(f"bridge alert lookup failed: {exc}")
        return

    for alert in pending:
        try:
            details = json.loads(alert["details_json"])
            if not isinstance(details, dict):
                raise ValueError("stored alert details are not an object")
            await asyncio.to_thread(send, alert["description"], details)
        except Exception as exc:
            logger.error(f"bridge alert {alert['id']} delivery failed: {exc}")
            continue

        try:
            ledger.acknowledge_alert(alert["id"])
        except Exception as exc:
            # The webhook succeeded, but the acknowledgement did not.  Leaving it pending
            # is intentional so the next pass can retry the durable state transition.
            logger.error(f"bridge alert {alert['id']} acknowledgement failed: {exc}")
