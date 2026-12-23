"""Age, size, expected files, the manifest and the live folder."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from backupproof import series
from backupproof.model import Report
from backupproof.reading import read_backup
from tests.conftest import DUMP, Tar, codes, set_age


def night(folder: Path, day: int, data: bytes, name: str = "db-2026-12-{:02d}.sql") -> Path:
    folder.mkdir(exist_ok=True)
    path = folder / name.format(day)
    path.write_bytes(data)
    set_age(path, (30 - day) * 24)
    return path


def test_each_series_gives_its_newest_file(tmp_path: Path) -> None:
    folder = tmp_path / "b"
    for day in (1, 2, 3):
        night(folder, day, b"x")
        night(folder, day, b"x", "files-{}.tar.gz")
    found = series.newest_of_each(folder)
    assert [(p.name, len(e)) for p, e in found] == [("db-2026-12-03.sql", 2), ("files-3.tar.gz", 2)]


def test_a_sudden_drop_shows(tmp_path: Path) -> None:
    folder = tmp_path / "b"
    earlier = [night(folder, d, b"x" * 1000) for d in (3, 2, 1)]
    for size, expected in ((499, ["BP04"]), (501, [])):
        report = Report("x")
        series.check_series(night(folder, 4, b"x" * size), earlier, report)
        assert codes(report) == expected


def test_the_same_file_again(tmp_path: Path) -> None:
    folder = tmp_path / "b"
    report = Report("x")
    series.check_series(night(folder, 2, b"same"), [night(folder, 1, b"same")], report)
    assert codes(report) == ["BP10"]


def test_age(tmp_path: Path) -> None:
    path = night(tmp_path, 28, b"x")
    old, fresh = Report("x"), Report("x")
    series.check_age(path, old, 26 * 3600, time.time())
    series.check_age(path, fresh, 72 * 3600, time.time())
    assert codes(old) == ["BP03"] and "48 hours old" in old.findings[0].evidence
    assert codes(fresh) == []


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        ("*.docx", []),
        ("letter.docx", []),
        ("customers", []),
        ("*.xlsx", ["BP08"]),
        ("void.txt", ["BP08"]),
    ],
)
def test_expected_files_and_tables(make_tar: Tar, pattern: str, expected: list[str]) -> None:
    files = {"./docs/letter.docx": b"PK\x03\x04", "db.sql": DUMP, "void.txt": b""}
    backup = read_backup(make_tar(files), limit=1 << 40)
    series.check_expected(backup, [pattern])
    assert codes(backup.report) == expected


@pytest.fixture
def live(tmp_path: Path) -> Path:
    folder = tmp_path / "live"
    (folder / "sub").mkdir(parents=True)
    for name in ("a.txt", "b.txt", "sub/c.txt"):
        (folder / name).write_bytes(name.encode() * 50)
        os.utime(folder / name, (1_700_000_000, 1_700_000_000))
    return folder


def saved(live: Path) -> dict[str, bytes]:
    return {
        f"srv/live/{p.relative_to(live).as_posix()}": p.read_bytes()
        for p in live.rglob("*") if p.is_file()
    }  # fmt: skip


def test_the_manifest_notices_what_a_bare_tar_cannot(make_tar: Tar, live: Path) -> None:
    manifest = live.parent / "m.sha256"
    manifest.write_text("\n".join(series.write_manifest(live)) + "\n", encoding="utf-8")
    expected = series.read_manifest(manifest)
    assert list(expected) == ["a.txt", "b.txt", "sub/c.txt"]
    path = make_tar(saved(live))
    whole = read_backup(path, limit=1 << 40)
    series.check_manifest(whole, expected)
    assert codes(whole.report) == [] and "all 3 files" in whole.report.done[-1]

    data = path.read_bytes()
    path.write_bytes(data.replace(b"b.txtb.txt", b"b.txtB.txt", 1))
    changed = read_backup(path, limit=1 << 40)
    assert codes(changed.report) == []
    series.check_manifest(changed, expected)
    assert codes(changed.report) == ["BP11"] and "b.txt" in changed.report.findings[0].evidence


def test_live_folder(make_tar: Tar, live: Path) -> None:
    files = saved(live)
    path = make_tar(files)
    # Edited and created after the backup: that is ordinary life.
    (live / "a.txt").write_text("edited today")
    (live / "new.txt").write_text("new today")
    backup = read_backup(path, limit=1 << 40)
    series.check_folder(backup, live)
    assert codes(backup.report) == []
    assert any("2 files are new or were changed" in n for n in backup.report.notes)

    # Old, and not in the backup; old, and different in it.
    del files["srv/live/b.txt"]
    files["srv/live/sub/c.txt"] = b"something else"
    backup = read_backup(make_tar(files), limit=1 << 40)
    series.check_folder(backup, live)
    assert sorted(codes(backup.report)) == ["BP08", "BP11"]


@pytest.mark.parametrize("text", ["", "hello\n", "abc  file\n"])
def test_a_bad_manifest_is_refused(tmp_path: Path, text: str) -> None:
    path = tmp_path / "m"
    path.write_text(text)
    with pytest.raises(ValueError):
        series.read_manifest(path)
