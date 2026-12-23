"""Reads one backup to its last byte. Nothing from it is written to a chosen path."""

from __future__ import annotations

import bz2
import gzip
import hashlib
import lzma
import sqlite3
import struct
import tarfile
import tempfile
import zipfile
import zlib
from collections.abc import Callable
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import IO, cast

from backupproof.content import HEAD, holds_what_it_says
from backupproof.model import Level, Report
from backupproof.sqldump import LINE, DumpReader, dump_kind

CHUNK = 1 << 20
SQLITE = b"SQLite format 3\x00"
BROKEN = (
    EOFError, OSError, zlib.error, lzma.LZMAError, tarfile.TarError, zipfile.BadZipFile,
    # What the standard library raises when a damaged number or name reaches it.
    ValueError, OverflowError, struct.error,
)  # fmt: skip
_PACKED: tuple[tuple[bytes, str, Callable[[Path], IO[bytes]]], ...] = (
    (b"\x1f\x8b", "gzip", lambda p: cast("IO[bytes]", gzip.open(p))),
    (b"BZh", "bzip2", lambda p: cast("IO[bytes]", bz2.open(p))),
    (b"\xfd7zXZ\x00", "xz", lambda p: cast("IO[bytes]", lzma.open(p))),
)


class TooLargeError(Exception):
    pass


@dataclass(frozen=True)
class Member:
    name: str
    size: int
    sha256: str
    mtime: float | None


@dataclass
class Backup:
    """What came out of the backup."""

    report: Report
    limit: int
    members: dict[str, Member] = field(default_factory=dict)
    checkable: int = 0
    wrong: list[str] = field(default_factory=list)
    dumps: list[tuple[str, DumpReader]] = field(default_factory=list)
    truncated: bool = False
    single: bool = False  # one file, not an archive of files
    work: Path = field(default_factory=Path)
    _databases: dict[str, Path] = field(default_factory=dict)

    # ---- one file ---------------------------------------------------------

    def take(self, name: str, stream: IO[bytes], mtime: float | None) -> None:
        """Read a file to its end: digest, content, and what is special about its kind."""
        head = _read_full(stream, HEAD)
        digest = hashlib.sha256()
        size = 0
        kind = dump_kind(head)
        reader = DumpReader(kind) if kind else None
        copy: IO[bytes] | None = None
        if head.startswith(SQLITE) or name.endswith(("-wal", "-journal")):
            path = self.work / f"db{len(self._databases)}"
            self._databases[name] = path
            copy = path.open("wb")
        try:
            block, rest = head, b""
            while block:
                digest.update(block)
                size += len(block)
                self.report.size += len(block)
                if self.report.size > self.limit:
                    raise TooLargeError
                if copy:
                    copy.write(block)
                if reader:
                    lines = (rest + block).split(b"\n")
                    rest = lines.pop()
                    for line in lines:
                        reader.feed(line + b"\n")
                    if len(rest) > LINE:
                        reader.feed(rest)
                        rest = b""
                block = stream.read(CHUNK)
            if reader and rest:
                reader.feed(rest)
        finally:
            if copy:
                copy.close()
            if reader:
                self.dumps.append((name, reader))
        self.report.files += 1
        self.members[name] = Member(name, size, digest.hexdigest(), mtime)
        # One file that was recognised needs no judgement of its name.
        known = self.single and not self.report.kind.startswith("file")
        verdict = None if known else holds_what_it_says(name, head)
        if verdict is not None:
            self.checkable += 1
            if not verdict:
                self.wrong.append(name)
        if head.startswith(b"PGDMP") and self.report.kind != "PostgreSQL archive":
            self.report.notes.append(f"{name} is a pg_dump archive; its content was not read")

    # ---- after the last file ----------------------------------------------

    def judge(self) -> None:
        report = self.report
        for name, reader in self.dumps:
            self._judge_dump(name, reader)
        self._judge_databases()
        if self.wrong:
            share = len(self.wrong) / self.checkable
            many = len(self.wrong) >= 5 and share >= 0.2
            report.add(
                "BP09", Level.CRITICAL if many else Level.MEDIUM,
                f"{len(self.wrong)} of {self.checkable} files with a known type, "
                f"for example {', '.join(self.wrong[:3])}",
            )  # fmt: skip
        elif self.checkable and not self.single:
            report.done.append(f"compared {self.checkable} files with what their names say")

    def _judge_dump(self, name: str, reader: DumpReader) -> None:
        report = self.report
        where = "" if self.single else f"{name}: "
        if reader.kind == "error message" or reader.errors:
            text = reader.errors[0] if reader.errors else "only an error message"
            report.add("BP05", Level.CRITICAL, f"{where}the file holds an error: {text}")
            return
        if not reader.finished:
            if self.truncated and not where:
                return  # BP01 says it already
            place = (
                f"it ends among the rows of table {reader.cut_in}"
                if reader.cut_in
                else f"the last statement is about {reader.last_statement or 'nothing at all'}"
            )
            report.add(
                "BP05", Level.CRITICAL, f"{where}{reader.kind} without its last line; {place}"
            )
            return
        rows = sum(reader.rows.values())
        report.done.append(
            f"{where}{reader.kind} is complete: {len(reader.tables)} tables, "
            + (f"{rows} rows" if reader.rows else f"{len(reader.with_data)} of them with data")
        )
        if reader.tables and not reader.with_data:
            report.add("BP02", Level.MEDIUM, f"{where}{len(reader.tables)} tables and not one row")

    def _judge_databases(self) -> None:
        for name, path in self._databases.items():
            if name.endswith(("-wal", "-journal")) or not path.exists():
                continue
            base = self.work / "check.db"
            for old in self.work.glob("check.db*"):
                old.unlink()
            path.rename(base)
            for tail in ("-wal", "-journal"):
                beside = self._databases.get(name + tail)
                if beside and beside.exists():
                    beside.rename(base.with_name(base.name + tail))
            try:
                with closing(sqlite3.connect(base)) as db:
                    answer = [str(r[0]) for r in db.execute("PRAGMA integrity_check(5)")]
                    tables = db.execute(
                        "SELECT count(*) FROM sqlite_master WHERE type = 'table'"
                    ).fetchone()[0]
            except sqlite3.DatabaseError as exc:
                answer, tables = [str(exc)], 0
            if answer == ["ok"]:
                self.report.done.append(f"{name}: SQLite checked {tables} tables, all in order")
            else:
                self.report.add("BP06", Level.CRITICAL, f"{name}: {answer[0].splitlines()[0]}")


def _read_full(stream: IO[bytes], size: int) -> bytes:
    data = b""
    while len(data) < size and (block := stream.read(size - len(data))):
        data += block
    return data


def read_backup(path: Path, *, limit: int) -> Backup:
    """Never raises for a broken backup: that is an answer, not an error."""
    report = Report(str(path))
    backup = Backup(report, limit)
    if path.stat().st_size == 0:
        report.kind = "empty file"
        report.add("BP02", Level.CRITICAL, "the file has 0 bytes")
        return backup
    with tempfile.TemporaryDirectory(prefix="backupproof-", ignore_cleanup_errors=True) as work:
        backup.work = Path(work)
        try:
            _read(path, backup)
        except TooLargeError:
            report.unchecked.append(
                f"stopped after {limit:,} bytes (--max-size); the rest was not read"
            )
        except BROKEN as exc:
            backup.truncated = True
            report.add(
                "BP01", Level.CRITICAL,
                f"after {report.files} whole files and {report.size:,} bytes: {_reason(exc)}",
            )  # fmt: skip
        except (RuntimeError, NotImplementedError) as exc:  # zipfile: password, unknown method
            report.unchecked.append(f"the archive cannot be opened here: {exc}")
        if not (report.size or report.findings or report.unchecked):
            report.add("BP02", Level.CRITICAL, "nothing in it, or only files of 0 bytes")
        backup.judge()
    if report.files and not backup.truncated and not report.unchecked:
        what = "1 file" if report.files == 1 else f"{report.files} files"
        report.done.insert(0, f"read {what}, {report.size:,} bytes, to the last one")
    return backup


def _reason(exc: BaseException) -> str:
    return str(exc) or type(exc).__name__


def _read(path: Path, backup: Backup) -> None:
    report = backup.report
    with path.open("rb") as raw:
        first = raw.read(HEAD)
    if first.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        report.kind = "zip"
        _read_zip(path, backup)
        return
    packed = next((f" in {name}" for mark, name, _ in _PACKED if first.startswith(mark)), "")
    with open_unpacked(path) as stream:
        head = _read_full(stream, HEAD)
        if not any(head) and _only_zeros(stream, backup.limit):
            report.kind = "zeros"
            report.add("BP02", Level.CRITICAL, "it holds nothing but zeros")
            return
    # The end of gzip, bzip2 and xz data carries a checksum, so reading to the
    # last byte proves the content. A bare tar or dump has none.
    if head[257:262] == b"ustar" or _old_tar(head):
        report.kind = "tar" + packed
        with open_unpacked(path) as stream:
            _read_tar(stream, backup)
        if not packed:
            report.notes.append(
                "a bare tar has no checksum: changed bytes inside a file cannot be noticed "
                "without --manifest or --compare"
            )
        return
    inner = path.stem if packed else path.name
    backup.single = True
    kind = dump_kind(head)
    if head.startswith(SQLITE):
        report.kind = "SQLite database" + packed
    elif head.startswith(b"PGDMP"):
        report.kind = "PostgreSQL archive"
    elif kind:
        report.kind = kind + packed
    elif first.startswith(b"\x28\xb5\x2f\xfd"):
        report.kind = "zstd"
        report.unchecked.append("zstd is not supported: unpack it first (zstd -d) and check that")
        return
    elif not packed and holds_what_it_says(path.name, first) is False:
        report.kind = "unknown"
        report.add("BP09", Level.CRITICAL, f"{path.name} does not start like such a file")
        return
    elif packed:
        report.kind = "file" + packed
    else:
        report.kind = "unknown"
        report.unchecked.append("this is no kind of backup that BackupProof knows")
        return
    with open_unpacked(path) as stream:
        backup.take(inner, stream, path.stat().st_mtime)
    if report.kind == "PostgreSQL archive":
        _judge_pgdump_archive(path, report)


def _only_zeros(stream: IO[bytes], limit: int) -> bool:
    size = 0
    while block := stream.read(CHUNK):
        size += len(block)
        if size > limit:
            raise TooLargeError
        if block.count(0) != len(block):
            return False
    return True


def _judge_pgdump_archive(path: Path, report: Report) -> None:
    from backupproof.postgres import list_archive

    problem = list_archive(path)
    if problem is None:
        report.done.append("pg_restore read the table of contents")
        report.unchecked.append("the rows of a pg_dump archive are only read by --restore")
    elif problem.startswith("not installed"):
        report.unchecked.append("pg_restore is not installed, so the archive was not opened")
    else:
        report.add("BP01", Level.CRITICAL, f"pg_restore: {problem}")


def _old_tar(head: bytes) -> bool:
    if len(head) < 512 or not head[0]:
        return False
    try:
        tarfile.TarInfo.frombuf(head[:512], "utf-8", "surrogateescape")
    except tarfile.TarError:
        return False
    return True


def _outside(name: str) -> bool:
    path = PurePosixPath(name.replace("\\", "/"))
    return path.is_absolute() or ".." in path.parts or name[1:3] in (":\\", ":/")


def _read_tar(stream: IO[bytes], backup: Backup) -> None:
    report = backup.report
    with tarfile.open(fileobj=stream, mode="r:") as tar:
        while (info := tar.next()) is not None:
            _check_name(info.name, info.linkname if info.issym() or info.islnk() else "", report)
            if info.isfile():
                content = tar.extractfile(info)
                assert content is not None
                backup.take(info.name, content, info.mtime)
                if backup.members[info.name].size != info.size:
                    raise EOFError(f"{info.name} ends early")
            tar.members.clear()  # type: ignore[attr-defined]  # memory for millions of files
        # tarfile stops in silence at a header it cannot read and at a file that
        # simply ends. The place where it stopped tells the three cases apart.
        stream.seek(tar.offset)
        end = _read_full(stream, 512)
        if len(end) < 512:
            raise EOFError("the end mark of the archive is missing; it was cut off")
        if any(end):
            raise tarfile.ReadError("the header of the next file is damaged")
        while stream.read(CHUNK):
            pass  # to the checksum at the end of gzip, bzip2 and xz


def _check_name(name: str, link: str, report: Report) -> None:
    if any(f.code == "BP07" for f in report.findings):
        return
    if _outside(name) and not name.startswith("/"):
        report.add("BP07", Level.HIGH, f"it holds the name {name!r}")
    elif link and ".." in PurePosixPath(link).parts:
        depth = len(PurePosixPath(name).parts) - 1
        if PurePosixPath(link).parts.count("..") > depth:
            report.notes.append(f"the link {name!r} leads out of the archive, to {link!r}")


def _read_zip(path: Path, backup: Backup) -> None:
    with zipfile.ZipFile(path) as archive, path.open("rb") as raw:
        for info in archive.infolist():
            _check_name(info.filename, "", backup.report)
            if info.is_dir():
                continue
            with archive.open(info) as content:  # checks the name, the password flag, the CRC
                start = _data_start(raw, info)
                stream: IO[bytes] = content
                if info.compress_type == zipfile.ZIP_DEFLATED:
                    raw.seek(start)
                    stream = cast("IO[bytes]", _Inflated(raw, info))
                backup.take(info.filename, stream, _zip_time(info))


def _data_start(raw: IO[bytes], info: zipfile.ZipInfo) -> int:
    """A zip describes each file twice. Python believes the list at the end, others
    believe the header in front of the data; both have to say the same."""
    raw.seek(info.header_offset)
    header = struct.unpack("<4s5H3L2H", _read_full(raw, 30))
    if header[3] != info.compress_type or (header[2] ^ info.flag_bits) & 1:
        raise zipfile.BadZipFile(f"{info.filename} is described in two ways that do not agree")
    return int(info.header_offset + 30 + header[9] + header[10])


class _Inflated:
    """Python's zip reader stops when it has enough bytes and does not mind when the
    compressed data has no proper end; unzip refuses to restore such a file."""

    def __init__(self, raw: IO[bytes], info: zipfile.ZipInfo) -> None:
        self._raw, self._info = raw, info
        self._left = info.compress_size
        self._box = zlib.decompressobj(-15)
        self._crc = self._size = 0

    def read(self, size: int) -> bytes:
        while not self._box.eof:
            piece = self._box.unconsumed_tail
            if not piece:
                piece = self._raw.read(min(self._left, CHUNK))
                self._left -= len(piece)
            data = self._box.decompress(piece, size)
            if data:
                self._crc = zlib.crc32(data, self._crc)
                self._size += len(data)
                return data
            if not piece and not self._box.eof:
                raise EOFError(f"{self._info.filename}: the compressed data has no end")
        if self._left or self._box.unused_data:
            raise zipfile.BadZipFile(f"{self._info.filename}: the compressed data ends too early")
        if self._crc != self._info.CRC or self._size != self._info.file_size:
            raise zipfile.BadZipFile(f"{self._info.filename}: the checksum does not match")
        return b""


def _zip_time(info: zipfile.ZipInfo) -> float | None:
    if info.date_time[0] <= 1980:  # what programs write when they do not know
        return None
    try:
        return datetime(*info.date_time).timestamp()
    except (ValueError, OSError, OverflowError):  # a damaged date, not a damaged file
        return None


def open_unpacked(path: Path) -> IO[bytes]:
    with path.open("rb") as raw:
        first = raw.read(8)
    for mark, _, opener in _PACKED:
        if first.startswith(mark):
            return opener(path)
    return path.open("rb")
