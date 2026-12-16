"""Send messages using Discord."""

import logging
import os
from typing import Any

from layer_values_monitor.logger import console_logger

from discordwebhook import Discord


def _check_http_success(response: object, bot_name: str) -> None:
    """Only a successful HTTP response confirms delivery."""
    status_code = getattr(response, "status_code", None)
    if not isinstance(status_code, int) or not 200 <= status_code < 300:
        raise RuntimeError(f"Discord webhook {bot_name} returned HTTP {status_code}")


def generic_alert(msg: str, description: str = None) -> None:
    """Send a Discord message via webhook.

    Args:
        msg: The message content to send
        description: Optional description/alert type (e.g., "Found Something", "DISPUTE SKIPPED")

    """
    send_discord_msg(msg, description=description)
    return


def get_alert_bot_1() -> Discord:
    """Read the Discord webhook url from the environment."""
    DISCORD_WEBHOOK_URL_1 = os.getenv("DISCORD_WEBHOOK_URL_1")
    if DISCORD_WEBHOOK_URL_1 is None:
        raise Exception("At least one DISCORD_WEBHOOK_URL is required.")
    alert_bot_1 = Discord(url=DISCORD_WEBHOOK_URL_1)
    return alert_bot_1


def get_alert_bot_2() -> Discord:
    """Read the Discord webhook url from the environment."""
    return Discord(url=os.getenv("DISCORD_WEBHOOK_URL_2"))


def get_alert_bot_3() -> Discord:
    """Read the Discord webhook url from the environment."""
    return Discord(url=os.getenv("DISCORD_WEBHOOK_URL_3"))


def send_discord_msg(msg: str, description: str = None) -> None:
    """Send Discord alert.

    Args:
        msg: The message content to send
        description: Optional description/alert type line. If None, uses "❗Found Something❗"

    """
    # Get logger for file logging (not console)
    file_logger = logging.getLogger(__name__)

    MONITOR_NAME = os.getenv("MONITOR_NAME", "LVM")

    # First line: Monitor name only (bold)
    first_line = f"LVM: **{MONITOR_NAME}**\n"

    # Second line: Description/alert type, then message content
    if description:
        second_line = f"{description}\n{msg}"
        display_description = description
    else:
        # Default description for regular alerts
        second_line = f"❗**FOUND SOMETHING**❗\n{msg}"
        display_description = "❗**FOUND SOMETHING**❗"

    # Add separator line at the end of message for better readability
    separator = "\n" + "─" * 50 + "\n"
    full_message = first_line + second_line + separator

    primary_response = get_alert_bot_1().post(content=full_message)
    _check_http_success(primary_response, "primary")
    try:
        secondary_response = get_alert_bot_2().post(content=full_message)
        _check_http_success(secondary_response, "secondary")
    except Exception as e:
        # Log to file only, not terminal
        file_logger.debug(f"Alert bot 2 not used: {e}")
        pass
    try:
        tertiary_response = get_alert_bot_3().post(content=full_message)
        _check_http_success(tertiary_response, "tertiary")
    except Exception as e:
        # Log to file only, not terminal
        file_logger.debug(f"Alert bot 3 not used: {e}")
        pass

    # Clean console output - just show alert sent + description
    console_logger.info(f"Discord alert sent! {display_description}")
    return


def deprecated_query_type_alert(
    query_type: str,
    query_id: str,
    report_value: str,
    reporter: str,
    tx_hash: str,
) -> None:
    """Send Discord alert when a report is submitted for a deprecated query type.

    Args:
        query_type: The deprecated query type (e.g. "TRBBridge")
        query_id: The query ID hex string
        report_value: The raw reported value
        reporter: Reporter address
        tx_hash: Transaction hash

    """
    alert_msg = (
        f"**QueryType:** {query_type}\n"
        f"**QueryId:** {query_id}\n"
        f"**Value:** {report_value}\n"
        f"**Reporter:** {reporter}\n"
        f"**Tx Hash:** {tx_hash}"
    )
    description = f"🚨 **DEPRECATED QUERY TYPE DETECTED ({query_type.upper()})**"
    send_discord_msg(alert_msg, description=description)


MAX_ALERT_VALUE_CHARS = 300


def bridge_ledger_alert(description: str, details: dict) -> None:
    """Send a bridge verification alert (unverified / deadline / resolved).

    Args:
        description: Discord description line, e.g. "🌉 **BRIDGE REPORT UNVERIFIED**"
        details: field-name -> value pairs rendered as bold markdown lines

    """

    # Discord rejects messages over 2000 characters, and reported strings are reporter-controlled:
    # without a cap, an oversized value would suppress the alert about its own bad report.
    def clip(value: object) -> str:
        text = str(value)
        return text if len(text) <= MAX_ALERT_VALUE_CHARS else text[:MAX_ALERT_VALUE_CHARS] + "…"

    msg = "\n".join(f"**{k}:** {clip(v)}" for k, v in details.items())
    generic_alert(msg, description=description)


def format_difference(diff: float, metric: str) -> str:
    """Format difference value based on metric type."""
    if metric.lower() == "percentage":
        return f"{diff * 100:.2f}%"
    elif metric.lower() == "range":
        return f"{diff:.4f}"
    return f"{diff}"


def format_values(reported: Any, trusted: Any, query_type: str = None) -> str:
    """Format reported and trusted values for display.

    Args:
        reported: The reported value
        trusted: The trusted value
        query_type: Optional query type (e.g., "EVMCall") for special formatting

    """
    if isinstance(reported, dict):
        reported_display = "\n".join([f"  {k}: {v}" for k, v in reported.items()])
        trusted_display = "\n".join([f"  {k}: {v}" for k, v in trusted.items()])
        return f"**Reported:**\n{reported_display}\n**Trusted:**\n{trusted_display}"

    # Format EVMCall bytes values as hex strings for better readability
    if query_type == "EVMCall" and isinstance(reported, bytes) and isinstance(trusted, bytes):
        reported_hex = "0x" + reported.hex()
        trusted_hex = "0x" + trusted.hex()
        # Also try to decode as uint256 if it's 32 bytes (common case)
        reported_decoded = ""
        trusted_decoded = ""
        if len(reported) == 32:
            try:
                from eth_abi import decode

                (reported_int,) = decode(["uint256"], reported)
                reported_decoded = f" ({reported_int})"
            except Exception:
                pass
        if len(trusted) == 32:
            try:
                from eth_abi import decode

                (trusted_int,) = decode(["uint256"], trusted)
                trusted_decoded = f" ({trusted_int})"
            except Exception:
                pass
        return f"**Reported:** {reported_hex}{reported_decoded}\n**Trusted:** {trusted_hex}{trusted_decoded}"

    return f"**Reported:** {reported}\n**Trusted:** {trusted}"


def build_alert_message(
    query_info: str,
    value_display: str,
    diff_str: str,
    reporter: str,
    power: str,
    tx_hash: str,
    query_type: str = None,
    disputer_info: str = None,
    level: str = None,
) -> str:
    """Build the formatted Discord alert message."""
    # Determine if this is a spot price query
    is_spot_price = query_type == "SpotPrice" or "/" in query_info

    # Build the message components
    components = []

    # Add Asset field only for spot price queries
    if is_spot_price:
        components.append(f"**Asset:** {query_info}")

    # Add QueryType field
    if query_type:
        components.append(f"**QueryType:** {query_type}")

    # Add Level field if available
    if level:
        components.append(f"**Level:** {level}")

    # Add the rest of the fields
    components.extend(
        [
            value_display,
            f"**Difference:** {diff_str}",
            f"**Reporter:** {reporter}",
            f"**Power:** {power}",
            f"**Tx Hash:** {tx_hash}",
        ]
    )

    # Add Disputer field if available
    if disputer_info:
        components.append(f"**Disputer:** {disputer_info}")

    return "\n".join(components)
