"""LVM helper functions."""

import csv
import logging
import math
import os
from datetime import UTC, datetime

from layer_values_monitor.constants import CSV_FILE_PATTERN, CURRENT_CSV_FILE, LOGS_DIR, TABLE

# Global state for the current CSV file.  The writer deliberately opens and
# closes the file for every row so a report is not left buffered on a crash.
_current_row_count = 0
_current_csv_has_header = False


def _get_max_table_rows() -> int:
    """Get MAX_TABLE_ROWS from environment, with default of 100000."""
    return int(os.getenv("MAX_TABLE_ROWS", "100000"))


def get_current_csv_path() -> str:
    """Get the full path to the current CSV file."""
    return os.path.join(LOGS_DIR, CURRENT_CSV_FILE)


def initialize_row_counter() -> None:
    """Initialize the row counter by counting existing rows in current CSV file."""
    global _current_csv_has_header, _current_row_count
    current_file = get_current_csv_path()
    _current_row_count, _current_csv_has_header = _scan_csv(current_file)
    logging.info(f"Initialized row counter: {_current_row_count} rows in current CSV file")


def should_create_new_file() -> bool:
    """Check if we should create a new file based on row count."""
    current_file = get_current_csv_path()
    if not os.path.exists(current_file):
        return True
    return _current_row_count >= _get_max_table_rows()


def create_new_csv_file() -> str:
    """Create a new CSV file with current timestamp and return its path."""
    global CURRENT_CSV_FILE, _current_csv_has_header, _current_row_count
    timestamp = int(datetime.now(UTC).timestamp())
    new_filename = CSV_FILE_PATTERN.format(timestamp=timestamp)
    new_filepath = os.path.join(LOGS_DIR, new_filename)

    # A fast burst can rotate more than once in the same second.  Never reuse
    # an existing path, since the old writer would truncate that file.
    while os.path.exists(new_filepath):
        timestamp += 1
        new_filename = CSV_FILE_PATTERN.format(timestamp=timestamp)
        new_filepath = os.path.join(LOGS_DIR, new_filename)

    # Update the current CSV file constant
    CURRENT_CSV_FILE = new_filename

    # Reset row counter for new file
    _current_row_count = 0
    _current_csv_has_header = False

    return new_filepath


def remove_0x_prefix(s: str) -> str:
    """Remove 0x prefix if there from hex string."""
    if s.startswith("0x"):
        return s[2:]
    return s


def decode_hex_value(hex_value: str) -> float:
    """Decode a hex value to a readable number."""
    # Remove 0x prefix if present
    if hex_value.startswith("0x"):
        hex_value = hex_value[2:]

    # Validate hex value length - oracle values should be 32 bytes (64 hex chars)
    if len(hex_value) > 64:
        raise ValueError(f"Hex value too long ({len(hex_value)} chars) - expected ≤64 chars: {hex_value[:100]}...")

    # Convert from hex to int
    value_int = int(hex_value, 16)

    value_scaled = value_int / (10**18)

    return value_scaled


def _scan_csv(csv_file: str) -> tuple[int, bool]:
    """Return the data-row count and whether the file has the current header."""
    if not os.path.exists(csv_file):
        return 0, False

    try:
        row_count = 0
        first_row = None
        with open(csv_file, newline="", encoding="utf-8") as stream:
            for row in csv.reader(stream):
                if not row:
                    continue
                row_count += 1
                if first_row is None:
                    first_row = row
        has_header = bool(first_row and first_row[0] == "REPORTER")
        return max(0, row_count - int(has_header)), has_header
    except (OSError, csv.Error, UnicodeError) as error:
        logging.error(f"Error reading current CSV file: {error}")
        return 0, False


def _format_csv_value(value: object) -> object:
    """Match pandas' empty representation for floating-point NaN values."""
    if isinstance(value, float) and math.isnan(value):
        return ""
    return value


def _write_csv_row(csv_file: str, entry: dict[str, str], *, header: bool, mode: str) -> None:
    """Write one row, optionally preceded by its header, and close the file."""
    os.makedirs(LOGS_DIR, exist_ok=True)
    fieldnames = list(entry.keys())
    with open(csv_file, mode, newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        if header:
            writer.writerow(fieldnames)
        writer.writerow(_format_csv_value(value) for value in entry.values())


def add_to_table(entry: dict[str, str]) -> None:
    """Add entry to table and save to CSV (without console output)."""
    global _current_csv_has_header, _current_row_count
    TABLE.append(entry)

    if _current_row_count >= _get_max_table_rows() and os.path.exists(get_current_csv_path()):
        csv_file = create_new_csv_file()
        _current_csv_has_header = True
        _write_csv_row(csv_file, entry, header=True, mode="w")
    else:
        csv_file = get_current_csv_path()
        is_empty = _current_row_count == 0 and not _current_csv_has_header and (
            not os.path.exists(csv_file) or os.path.getsize(csv_file) == 0
        )
        if is_empty:
            _current_csv_has_header = True
        _write_csv_row(csv_file, entry, header=is_empty, mode="a")

    _current_row_count += 1
