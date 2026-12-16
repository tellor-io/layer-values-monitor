"""Tests for the report CSV writer."""

import csv
from datetime import UTC, datetime

from layer_values_monitor import utils

import pytest


@pytest.fixture
def isolated_csv(tmp_path, monkeypatch):
    """Give the CSV helpers an isolated output directory and clean globals."""
    monkeypatch.setattr(utils, "LOGS_DIR", str(tmp_path))
    monkeypatch.setattr(utils, "CURRENT_CSV_FILE", "table_current.csv")
    monkeypatch.setattr(utils, "_current_row_count", 0)
    monkeypatch.setattr(utils, "_current_csv_has_header", False, raising=False)
    monkeypatch.setenv("MAX_TABLE_ROWS", "100000")
    utils.TABLE.clear()
    yield tmp_path
    utils.TABLE.clear()


def _entry(value: object) -> dict[str, object]:
    """Return a small report row with a stable column order."""
    return {"REPORTER": "reporter", "QUERY_TYPE": "SpotPrice", "VALUE": value}


def test_first_row_has_header_and_preserves_csv_values(isolated_csv):
    """A new file starts with a header and retains commas, quotes and newlines."""
    entry = _entry('comma, quote " and line\nbreak — café 🚀')

    utils.add_to_table(entry)

    with (isolated_csv / "table_current.csv").open(newline="", encoding="utf-8") as stream:
        rows = list(csv.reader(stream))
    assert rows == [list(entry), list(map(str, entry.values()))]


def test_headerless_file_count_and_append_survive_restart(isolated_csv):
    """Files written by the old writer remain appendable without an inserted header."""
    path = isolated_csv / "table_current.csv"
    with path.open("w", newline="", encoding="utf-8") as stream:
        csv.writer(stream, lineterminator="\n").writerows([["old-1", "one"], ["old-2", "two"]])

    utils.initialize_row_counter()
    assert utils._current_row_count == 2
    utils.add_to_table({"REPORTER": "old-3", "QUERY_TYPE": "three"})

    with path.open(newline="", encoding="utf-8") as stream:
        rows = list(csv.reader(stream))
    assert rows == [["old-1", "one"], ["old-2", "two"], ["old-3", "three"]]
    assert utils._current_row_count == 3


def test_headered_file_count_survives_restart(isolated_csv):
    """A writer-created header is not counted as a data row after restart."""
    utils.add_to_table(_entry("one"))
    utils.initialize_row_counter()

    assert utils._current_row_count == 1
    utils.add_to_table(_entry("two"))

    with (isolated_csv / "table_current.csv").open(newline="", encoding="utf-8") as stream:
        assert list(csv.reader(stream)) == [list(_entry("one")), list(_entry("one").values()), list(_entry("two").values())]


def test_rotation_does_not_overwrite_same_second_and_starts_header(isolated_csv, monkeypatch):
    """Rapid rotations produce distinct files even when timestamps share a second."""
    monkeypatch.setenv("MAX_TABLE_ROWS", "1")

    class FrozenDate:
        @classmethod
        def now(cls, tz):
            assert tz is UTC
            return datetime(2026, 12, 16, 12, 0, 0, tzinfo=UTC)

    monkeypatch.setattr(utils, "datetime", FrozenDate)
    utils.add_to_table(_entry("one"))
    utils.add_to_table(_entry("two"))

    files = list(isolated_csv.glob("table_*.csv"))
    assert len(files) == 2
    current = isolated_csv / "table_current.csv"
    rotated = next(path for path in files if path != current)
    for path, value in ((rotated, "two"), (current, "one")):
        with path.open(newline="", encoding="utf-8") as stream:
            assert list(csv.reader(stream)) == [list(_entry("one")), list(_entry(value).values())]


def test_rotation_keeps_maximum_data_rows(isolated_csv, monkeypatch):
    """The configured limit applies to data rows and does not count the header."""
    monkeypatch.setenv("MAX_TABLE_ROWS", "2")

    utils.add_to_table(_entry("one"))
    utils.add_to_table(_entry("two"))
    utils.add_to_table(_entry("three"))

    current = isolated_csv / "table_current.csv"
    with current.open(newline="", encoding="utf-8") as stream:
        assert list(csv.reader(stream)) == [list(_entry("one")), list(_entry("one").values()), list(_entry("two").values())]

    rotated = next(path for path in isolated_csv.glob("table_*.csv") if path != current)
    with rotated.open(newline="", encoding="utf-8") as stream:
        assert list(csv.reader(stream)) == [list(_entry("one")), list(_entry("three").values())]


def test_writer_creates_missing_log_directory(isolated_csv):
    """A first report creates the configured log directory when it is absent."""
    isolated_csv.rmdir()

    utils.add_to_table(_entry("value"))

    assert (isolated_csv / "table_current.csv").is_file()
