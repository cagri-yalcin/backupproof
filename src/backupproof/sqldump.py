"""Reads a plain SQL dump line by line: is it finished, and what is in it?"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

LINE = 1 << 20  # a longer line arrives in pieces

_HEADS = (
    (b"-- PostgreSQL database cluster dump", "PostgreSQL cluster dump"),
    (b"-- PostgreSQL database dump", "PostgreSQL dump"),
    (b"-- MySQL dump", "MySQL dump"),
    (b"-- MariaDB dump", "MariaDB dump"),
    (b"PRAGMA foreign_keys=OFF;", "SQLite dump"),
)
_ENDS = {
    "PostgreSQL cluster dump": re.compile(rb"^-- PostgreSQL database cluster dump complete\s*$"),
    "PostgreSQL dump": re.compile(rb"^-- PostgreSQL database dump complete\s*$"),
    "MySQL dump": re.compile(rb"^-- Dump completed\b"),
    "MariaDB dump": re.compile(rb"^-- Dump completed\b"),
    "SQLite dump": re.compile(rb"^COMMIT;\s*$"),
}
_ERROR = re.compile(
    rb"^(?:pg_dump|pg_dumpall|mysqldump|mariadb-dump): .*(?:error|denied|failed)", re.I
)
_CREATE = re.compile(rb"^CREATE TABLE (?:IF NOT EXISTS )?([^\s(]+)")
_COPY = re.compile(rb"^COPY (\S+) .*FROM stdin;")
_SERVER = re.compile(
    rb"^(?:(?:CREATE|DROP|ALTER) (?:DATABASE|ROLE|USER|TABLESPACE)\b"
    rb"|\\connect\b|\\c\s|COPY .*\bPROGRAM\b)",
    re.I,
)
_INSERT = re.compile(rb"^INSERT INTO ([^\s(]+)")


def dump_kind(head: bytes) -> str | None:
    """From the first bytes, never from the name."""
    for mark, kind in _HEADS:
        at = head.find(mark)
        if at == 0 or (at > 0 and head[at - 1 : at] == b"\n"):
            return kind
    first = head.split(b"\n", 1)[0]
    if _ERROR.match(first):
        return "error message"
    return None


@dataclass
class DumpReader:
    """Feed it every line; ask it at the end."""

    kind: str
    tables: list[str] = field(default_factory=list)
    with_data: set[str] = field(default_factory=set)
    rows: dict[str, int] = field(default_factory=dict)  # only where COPY allows counting
    errors: list[str] = field(default_factory=list)
    last_statement: str = ""
    finished: bool = False
    #: A statement about the whole server or about programs; never load such a dump.
    server_wide: str = ""
    _copy: str | None = None
    _middle: bool = False  # inside a line longer than LINE

    def feed(self, line: bytes) -> None:
        middle, self._middle = self._middle, not line.endswith(b"\n")
        if middle:
            return
        if self._copy is not None:
            if line.rstrip(b"\r\n") == b"\\.":
                self._copy = None
            else:
                self.rows[self._copy] += 1
                self.with_data.add(self._copy)
            return
        if line.strip():
            # An end mark counts only when nothing but comments follows it.
            if self.kind != "error message" and _ENDS[self.kind].match(line):
                self.finished = True
            elif not line.startswith((b"--", b"\\unrestrict", b"/*M!")):
                self.finished = False
        if not self.server_wide and _SERVER.match(line):
            self.server_wide = line.decode("utf-8", "replace").strip()[:80]
        if match := _COPY.match(line):
            self._copy = self.last_statement = _name(match.group(1))
            self.rows[self._copy] = 0
        elif match := _CREATE.match(line):
            self.tables.append(_name(match.group(1)))
            self.last_statement = self.tables[-1]
        elif match := _INSERT.match(line):
            self.with_data.add(_name(match.group(1)))
            self.last_statement = _name(match.group(1))
        elif _ERROR.match(line) or line.startswith(b"ROLLBACK; -- due to errors"):
            self.errors.append(line.decode("utf-8", "replace").strip()[:200])

    @property
    def cut_in(self) -> str | None:
        """The table whose rows were being written when the file ended."""
        return self._copy


def _name(raw: bytes) -> str:
    return raw.decode("utf-8", "replace").replace('"', "").replace("`", "").removeprefix("public.")
