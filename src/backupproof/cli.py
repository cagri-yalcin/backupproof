"""Command line."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import textwrap
import time
import unicodedata
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from backupproof import __version__, postgres, series
from backupproof.model import RULES, Level, Report
from backupproof.reading import read_backup

OK, FOUND, UNPROVEN = 0, 1, 2
_COLOR = {Level.CRITICAL: "1;31", Level.HIGH: "31", Level.MEDIUM: "33", Level.LOW: "36"}


def _duration(text: str) -> float:
    match = re.fullmatch(r"(\d+)([hd])", text)
    if match is None:
        raise argparse.ArgumentTypeError("write it as 26h or 8d")
    return int(match.group(1)) * (3600 if match.group(2) == "h" else 86400)


def _size(text: str) -> int:
    match = re.fullmatch(r"(\d+)([MGT])", text)
    if match is None:
        raise argparse.ArgumentTypeError("write it as 500M, 200G or 2T")
    return int(match.group(1)) << {"M": 20, "G": 30, "T": 40}[match.group(2)]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="backupproof",
        description="Reads a backup back and says whether it could be restored.",
        epilog="exit codes: 0 fine, 1 a problem was found, 2 wrong usage or something could not "
        "be checked",
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    check = commands.add_parser("check", help="read backups to the last byte")
    check.add_argument(
        "paths", nargs="+", type=Path, metavar="PATH",
        help="a backup, or a folder: there the newest file of each series is checked",
    )  # fmt: skip
    check.add_argument("--max-age", type=_duration, metavar="AGE", help="as 26h or 8d")
    check.add_argument(
        "--expect", action="append", default=[], metavar="PATTERN",
        help="a file or a table that has to be there, as '*.docx' or orders; repeatable",
    )  # fmt: skip
    check.add_argument("--manifest", type=Path, help="compare with a list made by 'manifest'")
    check.add_argument("--compare", type=Path, metavar="FOLDER", help="compare with the live files")
    check.add_argument(
        "--restore", metavar="URL", default=os.environ.get("BACKUPPROOF_RESTORE"),
        help="load a PostgreSQL dump into a new database on this server, count the rows and drop "
        "it again; better given as BACKUPPROOF_RESTORE, because arguments are visible to others",
    )  # fmt: skip
    check.add_argument("--format", choices=("text", "json"), default="text")
    check.add_argument(
        "--fail-on", choices=[level.name.lower() for level in Level], default="high",
        help="exit code 1 from this level on (default: high)",
    )  # fmt: skip
    check.add_argument(
        "--max-size", type=_size, default=1 << 40, metavar="SIZE",
        help="stop after unpacking this much (default: 1T)",
    )  # fmt: skip

    manifest = commands.add_parser("manifest", help="write the SHA-256 of every file in a folder")
    manifest.add_argument("folder", type=Path)

    commands.add_parser("rules", help="explain every rule")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    args = _parser().parse_args(argv)
    try:
        if args.command == "rules":
            for rule in RULES.values():
                _say(f"{rule.code}  {rule.title}\n      {rule.why}\n      Fix: {rule.fix}\n")
            return OK
        if args.command == "manifest":
            if not args.folder.is_dir():
                raise ValueError(f"{args.folder} is not a folder")
            for line in series.write_manifest(args.folder):
                sys.stdout.write(line + "\n")
            return OK
        return _check(args)
    except (OSError, ValueError, postgres.RestoreError) as exc:
        _say(f"backupproof: {exc}", sys.stderr)
        return UNPROVEN


def _check(args: argparse.Namespace) -> int:
    server = postgres.Server.parse(args.restore) if args.restore else None
    expected = series.read_manifest(args.manifest) if args.manifest else None
    if args.compare and not args.compare.is_dir():
        raise ValueError(f"{args.compare} is not a folder")
    work: list[tuple[Path, list[Path]]] = []
    for path in args.paths:
        if path.is_dir():
            found = series.newest_of_each(path)
            if not found:
                raise ValueError(f"{path} holds no files")
            work += found
        elif path.is_file():
            work.append((path, []))
        else:
            raise ValueError(f"{path} does not exist")

    reports = []
    for path, earlier in work:
        backup = read_backup(path, limit=args.max_size)
        report = backup.report
        if args.max_age:
            series.check_age(path, report, args.max_age, time.time())
        series.check_series(path, earlier, report)
        series.check_expected(backup, args.expect)
        if expected:
            series.check_manifest(backup, expected)
        if args.compare:
            series.check_folder(backup, args.compare)
        if server and not backup.truncated and report.kind.startswith("PostgreSQL"):
            postgres.restore(path, backup, server)
        report.findings.sort(key=lambda f: (-f.level, f.code))
        reports.append(report)

    threshold = Level[args.fail_on.upper()]
    if args.format == "json":
        sys.stdout.write(json.dumps([_as_dict(r, threshold) for r in reports], indent=2) + "\n")
    else:
        color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        for report in reports:
            _print(report, threshold, color)
    states = {_verdict(r, threshold) for r in reports}
    return FOUND if "bad" in states else UNPROVEN if "unproven" in states else OK


def _verdict(report: Report, threshold: Level) -> str:
    if report.worst is not None and report.worst >= threshold:
        return "bad"
    return "unproven" if report.unchecked else "good"


def _as_dict(report: Report, threshold: Level) -> dict[str, object]:
    return {
        "path": report.path,
        "kind": report.kind,
        "verdict": _verdict(report, threshold),
        "files": report.files,
        "bytes_read": report.size,
        "findings": [
            {
                "code": f.code, "level": f.level.name.lower(), "title": f.rule.title,
                "evidence": f.evidence, "why": f.rule.why, "fix": f.rule.fix,
            }
            for f in report.findings
        ],
        "checked": report.done,
        "not_checked": report.unchecked,
        "notes": report.notes,
    }  # fmt: skip


def _print(report: Report, threshold: Level, color: bool) -> None:
    def paint(text: str, code: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if color else text

    width = max(60, min(110, shutil.get_terminal_size().columns))
    _say(paint(_clean(report.path), "1") + f"  ({report.kind})")
    for finding in report.findings:
        level = paint(f"{finding.level.name:8}", _COLOR[finding.level])
        _say(f"  {level}  {finding.code}  {finding.rule.title}")
        for text in (
            _clean(finding.evidence),
            f"Why: {finding.rule.why}",
            f"Fix: {finding.rule.fix}",
        ):
            _say(textwrap.fill(text, width, initial_indent=" " * 12, subsequent_indent=" " * 12))
    for text in report.unchecked:
        _say(f"  {paint('not checked', '33')}  {_clean(text)}")
    for text in report.done:
        _say(f"  {paint('checked', '32')}   {_clean(text)}")
    for text in report.notes:
        _say(f"  note      {_clean(text)}")
    verdict = {
        "bad": paint("=> Do not rely on this backup.", "1;31"),
        "unproven": paint("=> Not proven: something could not be checked.", "1;33"),
        "good": paint("=> No problem found.", "1;32"),
    }
    _say(verdict[_verdict(report, threshold)] + "\n")


def _clean(text: str) -> str:
    """Names come from the archive; they must not steer the terminal."""
    return "".join(
        c if unicodedata.category(c) not in ("Cc", "Cf", "Cs") else repr(c)[1:-1] for c in text
    )


def _say(text: str, stream: TextIO | None = None) -> None:
    print(text, file=stream or sys.stdout)
