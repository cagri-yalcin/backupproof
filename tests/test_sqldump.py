"""Plain SQL dumps: finished or not, and what is in them."""

from __future__ import annotations

import gzip
from pathlib import Path

import pytest

from backupproof.model import Level
from tests.conftest import DUMP, check, codes

MYSQL = (
    b"-- MySQL dump 10.13  Distrib 8.0.40\n--\nCREATE TABLE `a` (\n  `id` int\n);\n"
    b"INSERT INTO `a` VALUES (1),(2);\n/*!40000 ALTER TABLE `a` ENABLE KEYS */;\n"
    b"-- Dump completed on 2026-12-23  3:00:01\n"
)
SANDBOX = b"/*M!999999\\- enable the sandbox mode */ \n-- MariaDB dump 10.19\n" + MYSQL[40:]
SQLITE = (
    b"PRAGMA foreign_keys=OFF;\nBEGIN TRANSACTION;\nCREATE TABLE a(x);\n"
    b"INSERT INTO a VALUES(1);\nCOMMIT;\n"
)


def write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "db.sql.gz"
    path.write_bytes(gzip.compress(data))
    return path


@pytest.mark.parametrize(
    "data", [DUMP, MYSQL, SANDBOX, SQLITE], ids=["pg", "mysql", "maria", "lite"]
)
def test_finished_and_cut_at_every_line(tmp_path: Path, data: bytes) -> None:
    report = check(write(tmp_path, data))
    assert report.findings == [] and any("is complete" in d for d in report.done)
    lines = data.splitlines(keepends=True)
    last = max(i for i, x in enumerate(lines) if b"complete" in x or x == b"COMMIT;\n")
    for cut in range(3, last + 1):
        assert codes(check(write(tmp_path, b"".join(lines[:cut])))) == ["BP05"], cut


def test_it_counts_tables_and_rows(tmp_path: Path) -> None:
    assert "PostgreSQL dump is complete: 2 tables, 3 rows" in check(write(tmp_path, DUMP)).done


def test_it_names_the_place_of_the_cut(tmp_path: Path) -> None:
    report = check(write(tmp_path, DUMP[: DUMP.index(b"2\tbora")]))
    assert "among the rows of table customers" in report.findings[0].evidence


def test_the_end_mark_as_data_is_no_end(tmp_path: Path) -> None:
    """A row may hold the very line that ends a dump."""
    trick = DUMP[: DUMP.index(b"2\tbora")] + b"-- PostgreSQL database dump complete\n"
    assert codes(check(write(tmp_path, trick))) == ["BP05"]
    early = DUMP[:30] + b"-- PostgreSQL database dump complete\nCREATE TABLE x (a int);\n"
    assert codes(check(write(tmp_path, early))) == ["BP05"]


@pytest.mark.parametrize(
    "text",
    [
        b"mysqldump: Got error: 1045: Access denied for user 'x'@'localhost'\n",
        b"pg_dump: error: connection to server failed: No such file or directory\n",
    ],
)
def test_an_error_message_saved_as_a_backup(tmp_path: Path, text: bytes) -> None:
    report = check(write(tmp_path, text))
    assert codes(report) == ["BP05"] and "holds an error" in report.findings[0].evidence


def test_an_error_in_the_middle(tmp_path: Path) -> None:
    text = MYSQL.replace(b"INSERT", b"mysqldump: Error 2013: Lost connection, query failed\nINSERT")
    assert codes(check(write(tmp_path, text))) == ["BP05"]
    rollback = SQLITE.replace(b"COMMIT;", b"ROLLBACK; -- due to errors")
    assert codes(check(write(tmp_path, rollback))) == ["BP05"]


def test_tables_without_one_row(tmp_path: Path) -> None:
    text = DUMP.replace(b"1\tayla\n2\tbora\n", b"").replace(
        b"1\tCREATE TABLE is only text here;\n", b""
    )
    report = check(write(tmp_path, text))
    assert codes(report) == ["BP02"] and report.worst == Level.MEDIUM


def test_lines_longer_than_the_reading_window(tmp_path: Path) -> None:
    """mysqldump writes rows of a whole table into one line."""
    huge = b"INSERT INTO `a` VALUES " + b"(1),\n"[:4] * 900_000 + b"(1);\n"
    text = MYSQL.replace(b"INSERT INTO `a` VALUES (1),(2);\n", huge)
    assert check(write(tmp_path, text)).findings == []
    fake = MYSQL.replace(b"(1),(2);\n", b"x" * (1 << 20) + b"-- Dump completed on\n")
    cut = fake[: fake.index(b"/*!40000")]
    assert codes(check(write(tmp_path, cut))) == ["BP05"]
