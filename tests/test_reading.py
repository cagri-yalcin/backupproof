"""Archives: whole, cut off, changed, hostile."""

from __future__ import annotations

import gzip
import io
import os
import random
import sqlite3
import tarfile
import zipfile
from contextlib import closing
from pathlib import Path

import pytest

from backupproof.model import Level
from backupproof.reading import read_backup
from tests.conftest import DUMP, PNG, Tar, check, codes

FILES = {f"d/f{i}.txt": b"some text " * (i * 60) for i in range(6)}
SUFFIXES = ["b.tar", "b.tar.gz", "b.tar.xz", "b.tar.bz2"]


def make_zip(path: Path, files: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return path


@pytest.mark.parametrize("name", SUFFIXES)
def test_a_whole_archive_is_read_to_the_end(make_tar: Tar, name: str) -> None:
    report = check(make_tar(FILES, name))
    assert report.findings == [] and report.unchecked == []
    assert report.files == 6 and report.size == sum(map(len, FILES.values()))


@pytest.mark.parametrize("name", SUFFIXES)
def test_every_cut_is_noticed(make_tar: Tar, name: str) -> None:
    path = make_tar(FILES, name)
    data = path.read_bytes()
    # A tar is padded with zeros after its end mark; nothing is lost there.
    end = len(data.rstrip(b"\x00")) if name == "b.tar" else len(data)
    for at in sorted({*random.Random(1).sample(range(1, end), 60), 512, 1024, 1536}):
        if at < end:
            path.write_bytes(data[:at])
            report = check(path)
            assert report.worst == Level.CRITICAL or report.unchecked, at


def test_a_cut_exactly_between_two_files_is_noticed(make_tar: Tar) -> None:
    """GNU tar and Python's tarfile both take this for a complete archive."""
    path = make_tar({"a.txt": b"x" * 512, "b.txt": b"y" * 512})
    path.write_bytes(path.read_bytes()[:1024])
    with tarfile.open(path) as tar:
        assert tar.getnames() == ["a.txt"]
    report = check(path)
    assert codes(report) == ["BP01"]
    assert "end mark" in report.findings[0].evidence


def test_a_damaged_header_in_the_middle_is_noticed(make_tar: Tar) -> None:
    """tarfile stops there in silence, as if the archive ended."""
    path = make_tar({"a.txt": b"x" * 512, "b.txt": b"y" * 512})
    data = bytearray(path.read_bytes())
    data[1024 + 5] ^= 0xFF
    path.write_bytes(data)
    assert "header of the next file" in check(path).findings[0].evidence


def test_the_checksum_after_the_archive_is_read_too(make_tar: Tar) -> None:
    """tarfile stops at the end mark, before the checksum of gzip."""
    path = make_tar(FILES, "b.tar.gz")
    data = bytearray(path.read_bytes())
    data[-6] ^= 1
    path.write_bytes(data)
    with tarfile.open(path) as tar:
        assert len(tar.getnames()) == 6
    assert codes(check(path)) == ["BP01"]


def test_a_changed_byte_in_a_zip_is_noticed(tmp_path: Path) -> None:
    path = make_zip(tmp_path / "b.zip", {"a.bin": os.urandom(5000)})
    data = bytearray(path.read_bytes())
    data[2000] ^= 1
    path.write_bytes(data)
    assert codes(check(path)) == ["BP01"]


def test_an_empty_file_and_an_empty_archive(tmp_path: Path, make_tar: Tar) -> None:
    empty = tmp_path / "db.sql.gz"
    empty.touch()
    assert codes(check(empty)) == ["BP02"]
    assert codes(check(make_tar({}))) == ["BP02"]
    assert codes(check(make_zip(tmp_path / "e.zip", {}))) == ["BP02"]
    hollow = tmp_path / "x.sql.gz"
    hollow.write_bytes(gzip.compress(b""))
    assert codes(check(hollow)) == ["BP02"]


@pytest.mark.parametrize("name", ["../../etc/cron.d/x", "a/../../x", "..\\..\\x", "C:\\x"])
def test_names_that_lead_outside(make_tar: Tar, name: str) -> None:
    assert codes(check(make_tar({name: b"x"}))) == ["BP07"]


def test_nothing_from_the_archive_lands_outside(make_tar: Tar, tmp_path: Path) -> None:
    before = {p.name for p in tmp_path.parent.iterdir()}
    check(make_tar({"../escaped.txt": b"x", "../e.db": b"SQLite format 3\x00" + b"x" * 90}))
    assert {p.name for p in tmp_path.parent.iterdir()} == before


def test_a_size_limit_stops_a_bomb_and_never_says_fine(tmp_path: Path) -> None:
    path = tmp_path / "bomb.gz"
    path.write_bytes(gzip.compress(b"\x00" * 30_000_000))
    report = check(path, limit=5_000_000)
    assert report.unchecked and report.size <= 5_000_000 + (1 << 20)
    assert not any("to the last one" in d for d in report.done)


def test_a_zip_with_a_password_is_not_called_fine(tmp_path: Path) -> None:
    path = make_zip(tmp_path / "b.zip", {"a.txt": b"hello"})
    data = bytearray(path.read_bytes())
    data[6] |= 1  # the flag "encrypted", in both headers
    data[data.index(b"PK\x01\x02") + 8] |= 1
    path.write_bytes(data)
    assert "password" in check(path).unchecked[0]


@pytest.mark.parametrize("data", [b"\x28\xb5\x2f\xfd" + b"x" * 50, b"\x01\x02\x03" * 400])
def test_what_it_does_not_know_is_not_called_fine(tmp_path: Path, data: bytes) -> None:
    path = tmp_path / "backup.bin"
    path.write_bytes(data)
    assert check(path).unchecked


def test_a_backup_that_is_itself_encrypted(tmp_path: Path) -> None:
    path = tmp_path / "db.sql.gz"
    path.write_bytes(bytes(range(200, 256)) * 50)
    assert codes(check(path)) == ["BP09"]


def test_no_changed_byte_of_a_zip_or_a_tar_makes_it_crash(tmp_path: Path, make_tar: Tar) -> None:
    files = {"a.txt": b"hello " * 30, "b/c.txt": b"x"}
    for path in (make_zip(tmp_path / "b.zip", files), make_tar(files, "b.tar")):
        data = path.read_bytes()
        for at in range(min(len(data), 3000)):
            path.write_bytes(data[:at] + bytes([data[at] ^ 0x81]) + data[at + 1 :])
            check(path)


def test_the_two_descriptions_in_a_zip_have_to_agree(tmp_path: Path) -> None:
    """Python reads this one without a word; unzip cannot restore it."""
    path = make_zip(tmp_path / "b.zip", {"a.txt": b"hello " * 300})
    data = bytearray(path.read_bytes())
    data[8] = 0  # "not compressed", only in the header in front of the data
    path.write_bytes(data)
    with zipfile.ZipFile(path) as archive:
        assert archive.testzip() is None
    assert codes(check(path)) == ["BP01"]


def test_compressed_data_without_an_end(tmp_path: Path) -> None:
    path = make_zip(tmp_path / "b.zip", {"a.txt": b"hello " * 300})
    data = bytearray(path.read_bytes())
    data[30 + len("a.txt")] ^= 1  # the bit that says "this is the last block"
    path.write_bytes(data)
    assert "has no end" in check(path).findings[0].evidence


def test_a_large_zip_member(tmp_path: Path) -> None:
    noise = random.Random(4).randbytes(700_000)
    path = make_zip(tmp_path / "b.zip", {"a": noise * 5, "zeros": bytes(9_000_000)})
    report = check(path)
    assert report.findings == [] and report.size == 12_500_000


# ---- SQLite ---------------------------------------------------------------


def database(path: Path, rows: int = 3000) -> bytes:
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT)")
        db.executemany("INSERT INTO t (name) VALUES (?)", [(f"name {i}",) for i in range(rows)])
        db.commit()
    return path.read_bytes()


def test_sqlite_inside_an_archive(tmp_path: Path, make_tar: Tar) -> None:
    good = database(tmp_path / "x.db")
    report = check(make_tar({"app.db": good}))
    assert report.findings == [] and any("SQLite checked 1 tables" in d for d in report.done)
    broken = good[:4096] + b"\xff" * 4096 + good[8192:]
    assert codes(check(make_tar({"app.db": broken}))) == ["BP06"]
    assert codes(check(make_tar({"app.db": good[: len(good) // 2]}))) == ["BP06"]


def test_a_bare_sqlite_file(tmp_path: Path) -> None:
    path = tmp_path / "copy.db"
    database(path)
    assert check(path).findings == []


def test_the_wal_file_beside_a_database_is_used(tmp_path: Path, make_tar: Tar) -> None:
    live = tmp_path / "live.db"
    db = sqlite3.connect(live)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("CREATE TABLE t (x)")
    db.execute("CREATE TABLE u (x)")
    db.commit()
    files = {"live.db": live.read_bytes(), "live.db-wal": Path(f"{live}-wal").read_bytes()}
    db.close()
    report = check(make_tar(files))
    assert any("SQLite checked 2 tables" in d for d in report.done), report


# ---- content --------------------------------------------------------------


def test_encrypted_documents_are_noticed(make_tar: Tar) -> None:
    noise = random.Random(3).randbytes(3000)
    files = {f"f{i}.docx": noise for i in range(4)} | {f"g{i}.txt.locked": noise for i in range(4)}
    report = check(make_tar(files | {"ok.png": PNG}))
    assert codes(report) == ["BP09"] and report.worst == Level.CRITICAL
    assert "8 of 9" in report.findings[0].evidence


def test_ordinary_files_are_left_alone(make_tar: Tar) -> None:
    files = {
        "utf16.txt": "merhaba".encode("utf-16"),
        "old.txt": "çığ şöyle".encode("cp1254"),
        "empty.docx": b"",
        "secret.docx": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"x" * 600,
        "unknown.dat": os.urandom(500),
        "log.txt": b"\x1b[31mred\x1b[0m\n",
    }
    assert check(make_tar(files)).findings == []


def test_one_odd_file_is_no_attack(make_tar: Tar) -> None:
    files = {f"f{i}.txt": b"text" for i in range(20)} | {"x.pdf": b"<html>404</html>"}
    assert check(make_tar(files)).worst == Level.MEDIUM


def test_the_digests_are_those_of_the_files(make_tar: Tar) -> None:
    import hashlib

    backup = read_backup(make_tar({"a": b"1" * 3_000_000}), limit=1 << 40)
    assert backup.members["a"].sha256 == hashlib.sha256(b"1" * 3_000_000).hexdigest()


def test_a_dump_inside_an_archive_is_read(make_tar: Tar) -> None:
    report = check(make_tar({"db/shop.sql": DUMP[:-60]}))
    assert codes(report) == ["BP05"] and "db/shop.sql" in report.findings[0].evidence


def test_reading_backwards_is_not_needed(make_tar: Tar) -> None:
    """A member of exactly 512 bytes makes tarfile step back; that must stay cheap."""
    path = make_tar({f"f{i}": os.urandom(512) for i in range(3000)}, "b.tar.gz")
    seeks = 0
    original = gzip._GzipReader._rewind  # type: ignore[attr-defined]

    def counting(self: io.RawIOBase) -> None:
        nonlocal seeks
        seeks += 1
        original(self)

    gzip._GzipReader._rewind = counting  # type: ignore[attr-defined]
    try:
        assert check(path).files == 3000
    finally:
        gzip._GzipReader._rewind = original  # type: ignore[attr-defined]
    assert seeks <= 2
