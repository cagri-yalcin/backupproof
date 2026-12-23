"""One backup among the ones before it, and against the files it was made from."""

from __future__ import annotations

import hashlib
import re
import statistics
from collections.abc import Iterable
from fnmatch import fnmatch
from pathlib import Path

from backupproof.model import Level, Report
from backupproof.reading import CHUNK, Backup


def newest_of_each(folder: Path) -> list[tuple[Path, list[Path]]]:
    """``db-2026-12-22.sql.gz`` and ``db-2026-12-23.sql.gz`` are one series.

    Returns for each series the newest file and the earlier ones, newest first.
    """
    series: dict[str, list[Path]] = {}
    for path in folder.iterdir():
        if path.is_file() and not path.name.startswith("."):
            series.setdefault(re.sub(r"\d+", "#", path.name), []).append(path)
    result = []
    for paths in series.values():
        paths.sort(key=lambda p: (p.stat().st_mtime, p.name), reverse=True)
        result.append((paths[0], paths[1:]))
    return sorted(result)


def check_age(path: Path, report: Report, max_age: float, now: float) -> None:
    age = now - path.stat().st_mtime
    if age > max_age:
        report.add("BP03", Level.HIGH, f"{_span(age)} old, allowed are {_span(max_age)}")
    else:
        report.done.append(f"{_span(max(age, 0))} old, allowed are {_span(max_age)}")


def _span(seconds: float) -> str:
    hours = seconds / 3600
    return f"{hours:.0f} hours" if hours < 72 else f"{hours / 24:.0f} days"


def check_series(path: Path, earlier: list[Path], report: Report) -> None:
    if not earlier:
        return
    size = path.stat().st_size
    usual = statistics.median(p.stat().st_size for p in earlier[:7])
    if len(earlier) >= 2 and size < usual / 2:
        report.add(
            "BP04", Level.HIGH,
            f"{size:,} bytes; the {len(earlier[:7])} before it have about {usual:,.0f}",
        )  # fmt: skip
    if size == earlier[0].stat().st_size and _digest(path) == _digest(earlier[0]):
        report.add("BP10", Level.LOW, f"equal to {earlier[0].name}")
    report.done.append(f"compared with {len(earlier)} earlier backups")


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        while block := file.read(CHUNK):
            digest.update(block)
    return digest.hexdigest()


def check_expected(backup: Backup, patterns: Iterable[str]) -> None:
    for pattern in patterns:
        hits = [m for n, m in backup.members.items() if _matches(n, pattern)]
        tables = [t for _, reader in backup.dumps for t in reader.tables if fnmatch(t, pattern)]
        if not hits and not tables:
            backup.report.add("BP08", Level.CRITICAL, f"nothing matches {pattern!r}")
        elif hits and not any(m.size for m in hits):
            backup.report.add("BP08", Level.CRITICAL, f"{hits[0].name} is there, but empty")
        else:
            backup.report.done.append(f"{pattern!r} is there")


def _matches(name: str, pattern: str) -> bool:
    clean = name.removeprefix("./")
    return fnmatch(clean, pattern) or fnmatch(clean, f"*/{pattern}")


def write_manifest(folder: Path) -> Iterable[str]:
    """The format of ``sha256sum``, so that tool can read it too."""
    for path in sorted(p for p in folder.rglob("*") if p.is_file() and not p.is_symlink()):
        yield f"{_digest(path)}  {path.relative_to(folder).as_posix()}"


def read_manifest(path: Path) -> dict[str, str]:
    expected = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        match = re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line)
        if match:
            expected[match.group(2).removeprefix("./")] = match.group(1)
        elif line.strip():
            raise ValueError(f"{path.name}, line {number}: not a line of sha256sum")
    if not expected:
        raise ValueError(f"{path.name} names no file")
    return expected


def check_manifest(backup: Backup, expected: dict[str, str]) -> None:
    found = _align(backup, expected)
    missing = [n for n in expected if n not in found]
    changed = [n for n in expected if n in found and found[n] != expected[n]]
    _report(backup.report, missing, changed, len(expected), "the manifest")


def check_folder(backup: Backup, folder: Path) -> None:
    """Against the live files. A file changed after the backup may differ."""
    live = {
        p.relative_to(folder).as_posix(): p
        for p in folder.rglob("*")
        if p.is_file() and not p.is_symlink()
    }
    if not live:
        backup.report.unchecked.append(f"{folder} holds no files to compare with")
        return
    found = _align(backup, live)
    times = {n: m.mtime for n, m in backup.members.items()}
    names = _names(backup, live)
    newest = max((t for t in times.values() if t is not None), default=0.0)
    missing, changed, later = [], [], 0
    for name, path in live.items():
        stamp = path.stat().st_mtime
        if name not in found:
            # Created after the newest file in the backup: it could not be in it.
            if stamp > newest + 2:
                later += 1
            else:
                missing.append(name)
        elif found[name] != _digest(path):
            saved = times[names[name]]
            if saved is not None and stamp > saved + 2:
                later += 1
            else:
                changed.append(name)
    _report(backup.report, missing, changed, len(live), folder.name)
    if later:
        backup.report.notes.append(f"{later} files are new or were changed after this backup")


def _names(backup: Backup, wanted: Iterable[str]) -> dict[str, str]:
    """wanted name -> name in the archive, which often has the folder in front."""
    clean = {n.replace("\\", "/").removeprefix("./").lstrip("/"): n for n in backup.members}
    wanted = list(wanted)
    prefixes = {""}
    for name in wanted[:50]:
        prefixes |= {c[: -len(name)] for c in clean if c.endswith("/" + name)}
    best = max(sorted(prefixes), key=lambda p: sum(p + n in clean for n in wanted))
    return {n: clean[best + n] for n in wanted if best + n in clean}


def _align(backup: Backup, wanted: Iterable[str]) -> dict[str, str]:
    return {n: backup.members[real].sha256 for n, real in _names(backup, wanted).items()}


def _report(report: Report, missing: list[str], changed: list[str], total: int, what: str) -> None:
    if missing:
        report.add(
            "BP08", Level.HIGH,
            f"{len(missing)} of {total} files of {what}, for example {', '.join(missing[:3])}",
        )  # fmt: skip
    if changed:
        report.add(
            "BP11", Level.CRITICAL,
            f"{len(changed)} of {total} files of {what}, for example {', '.join(changed[:3])}",
        )  # fmt: skip
    if not missing and not changed:
        report.done.append(f"all {total} files of {what} are there and equal")
