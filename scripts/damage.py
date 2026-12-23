"""Damages real archives in many places and asks every tool whether it notices.

The truth comes from restoring: GNU tar or unzip unpacks the damaged archive and the
result is compared with the original files. Needs Linux with tar, gzip, xz and unzip.

    python scripts/damage.py [ROUNDS]
"""

from __future__ import annotations

import gzip
import hashlib
import random
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

from backupproof.reading import read_backup
from backupproof.series import check_manifest

Digests = dict[str, str]


def build(folder: Path, rng: random.Random) -> None:
    words = [
        bytes(rng.choices(b"abcdefghijklmnopqrstuvwxyz", k=rng.randint(2, 9))) for _ in range(800)
    ]
    for i in range(120):
        path = folder / f"dir{i % 7}" / f"file{i}.txt"
        path.parent.mkdir(exist_ok=True)
        size = rng.choice([0, 40, 512, 3000, 20000])
        text = b""
        while len(text) < size:
            text += rng.choice(words) + b" "
        path.write_bytes(text[:size])


def digests(folder: Path) -> Digests:
    return {
        p.relative_to(folder).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in folder.rglob("*") if p.is_file()
    }  # fmt: skip


def ok(*command: str) -> bool:
    return subprocess.run(command, capture_output=True, check=False).returncode == 0


def readable(folder: Path) -> None:
    """A changed byte may hit the rights of a file; its content is not lost by that."""
    if folder.exists():
        ok("chmod", "-R", "u+rwX", str(folder))


def restores(archive: Path, original: Digests, out: Path) -> bool:
    readable(out)
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir()
    if archive.suffix == ".zip":
        ok("unzip", "-oq", str(archive), "-d", str(out))
    else:
        ok("tar", "-xf", str(archive), "-C", str(out))
    readable(out)
    return digests(out) == original


FORMATS: dict[str, tuple[list[str], str, Callable[[str], list[str]]]] = {
    "b.tar": (["tar", "-cf"], "tar -tf", lambda a: ["tar", "-tf", a]),
    "b.tar.gz": (["tar", "-czf"], "gzip -t", lambda a: ["gzip", "-t", a]),
    "b.tar.xz": (["tar", "-cJf"], "xz -t", lambda a: ["xz", "-t", a]),
    "b.zip": (["zip", "-qr"], "unzip -tq", lambda a: ["unzip", "-tq", a]),
}


def interrupted_dumps(rounds: int, rng: random.Random, work: Path) -> None:
    """``pg_dump | gzip`` where pg_dump dies: gzip closes its file in good order."""
    lines = ["--", "-- PostgreSQL database dump", "--", ""]
    for table in range(12):
        lines += [f"CREATE TABLE public.t{table} (id integer, name text);", ""]
    for table in range(12):
        lines += [f"COPY public.t{table} (id, name) FROM stdin;"]
        lines += [f"{i}\tname {i}" for i in range(rng.randint(1, 400))] + ["\\.", ""]
    lines += ["--", "-- PostgreSQL database dump complete", "--", ""]
    path = work / "db.sql.gz"
    gzip_noticed = found = 0
    path.write_bytes(gzip.compress("\n".join(lines).encode()))
    assert not read_backup(path, limit=1 << 40).report.findings
    for _ in range(rounds):
        cut = rng.randrange(3, len(lines) - 4)
        path.write_bytes(gzip.compress("\n".join(lines[:cut]).encode()))
        gzip_noticed += not ok("gzip", "-t", str(path))
        found += bool(read_backup(path, limit=1 << 40).report.findings)
    print(
        f"| .sql.gz | dump program died | {rounds} of {rounds} "
        f"| `gzip -t` {gzip_noticed} | BackupProof {found} | | |"
    )


def main() -> None:
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    rng = random.Random(2026)
    print(
        "| Archive | Damage | Something was lost | noticed by | "
        "| with `--manifest` | false warnings |"
    )
    print("|---|---|---:|---|---:|---:|---:|")
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        source = work / "data"
        source.mkdir()
        build(source, rng)
        original = digests(source)
        for name, (make, title, test) in FORMATS.items():
            whole = work / name
            subprocess.run([*make, str(whole), "."], cwd=source, check=True)
            data = whole.read_bytes()
            assert restores(whole, original, work / "out"), name
            assert not read_backup(whole, limit=1 << 40).report.findings, name
            for damage in ("cut off", "one byte changed"):
                lost = common = found = listed = false = 0
                for _ in range(rounds):
                    at = rng.randrange(1, len(data))
                    if damage == "cut off":
                        broken = data[:at]
                    else:
                        broken = (
                            data[:at] + bytes([data[at] ^ (1 << rng.randrange(8))]) + data[at + 1 :]
                        )
                    whole.write_bytes(broken)
                    is_lost = not restores(whole, original, work / "out")
                    backup = read_backup(whole, limit=1 << 40)
                    warned = bool(backup.report.findings or backup.report.unchecked)
                    if is_lost:
                        lost += 1
                        common += not ok(*test(str(whole)))
                        found += warned
                        check_manifest(backup, original)
                        listed += bool(backup.report.findings or backup.report.unchecked)
                    else:
                        false += warned
                print(
                    f"| {name[1:]} | {damage} | {lost} of {rounds} "
                    f"| `{title}` {common} | BackupProof {found} | {listed} | {false} |"
                )  # fmt: skip
        interrupted_dumps(rounds, rng, work)


if __name__ == "__main__":
    main()
