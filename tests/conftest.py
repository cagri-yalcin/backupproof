from __future__ import annotations

import io
import os
import tarfile
from collections.abc import Callable
from pathlib import Path

import pytest

from backupproof.model import Report
from backupproof.reading import read_backup

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 60
DUMP = (
    b"--\n-- PostgreSQL database dump\n--\n\n"
    b"CREATE TABLE public.customers (id integer, name text);\n"
    b"CREATE TABLE public.orders (id integer, note text);\n\n"
    b"COPY public.customers (id, name) FROM stdin;\n1\tayla\n2\tbora\n\\.\n\n"
    b"COPY public.orders (id, note) FROM stdin;\n1\tCREATE TABLE is only text here;\n\\.\n\n"
    b"--\n-- PostgreSQL database dump complete\n--\n\n"
)

Tar = Callable[..., Path]


@pytest.fixture
def make_tar(tmp_path: Path) -> Tar:
    def make(files: dict[str, bytes], name: str = "b.tar", mtime: float = 1_700_000_000) -> Path:
        path = tmp_path / name
        mode = {".gz": "w:gz", ".xz": "w:xz", ".bz2": "w:bz2"}.get(path.suffix, "w")
        with tarfile.open(path, mode) as tar:  # type: ignore[call-overload]
            for member, data in files.items():
                info = tarfile.TarInfo(member)
                info.size = len(data)
                info.mtime = int(mtime)
                tar.addfile(info, io.BytesIO(data))
        return path

    return make


def check(path: Path, limit: int = 1 << 40) -> Report:
    return read_backup(path, limit=limit).report


def codes(report: Report) -> list[str]:
    return [f.code for f in report.findings]


def set_age(path: Path, hours: float) -> None:
    import time

    stamp = time.time() - hours * 3600
    os.utime(path, (stamp, stamp))
