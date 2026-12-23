"""The real proof: load the dump into an empty PostgreSQL database and drop it again."""

from __future__ import annotations

import contextlib
import os
import re
import secrets
import shutil
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import IO
from urllib.parse import unquote, urlsplit

from backupproof.model import Level
from backupproof.reading import BROKEN, CHUNK, Backup, open_unpacked

#: The first minor versions whose psql knows \\restrict (August 2025).
_RESTRICT = {13: 22, 14: 19, 15: 14, 16: 10, 17: 6}
_COUNT = r"""
SELECT format('SELECT %L, count(*) FROM %I.%I;',
  CASE n.nspname WHEN 'public' THEN c.relname ELSE n.nspname || '.' || c.relname END,
  n.nspname, c.relname)
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind = 'r' AND n.nspname <> 'information_schema' AND n.nspname !~ '^pg_'
ORDER BY 1 \gexec
"""


class RestoreError(Exception):
    """The attempt itself failed; it says nothing about the backup."""


@dataclass(frozen=True)
class Server:
    env: dict[str, str]

    @classmethod
    def parse(cls, url: str) -> Server:
        parts = urlsplit(url)
        if parts.scheme not in ("postgresql", "postgres") or not parts.hostname:
            raise ValueError(
                "--restore needs an address such as postgresql://user:pw@host/postgres"
            )
        # Through the environment: arguments are visible to every user of the machine.
        env = {
            "PGHOST": parts.hostname,
            "PGPORT": str(parts.port or 5432),
            "PGDATABASE": parts.path.lstrip("/") or "postgres",
            "PGCONNECT_TIMEOUT": "10",
        }
        if parts.username:
            env["PGUSER"] = unquote(parts.username)
        if parts.password:
            env["PGPASSWORD"] = unquote(parts.password)
        return cls(env)

    def run(
        self, *command: str, database: str | None = None, stdin: IO[bytes] | bytes | None = None
    ) -> subprocess.CompletedProcess[str]:
        env = {**os.environ, **self.env, "LC_ALL": "C"}
        if database:
            env["PGDATABASE"] = database
        if stdin is None or isinstance(stdin, bytes):
            done = subprocess.run(
                command, env=env, capture_output=True, check=False, input=stdin or b""
            )
        else:
            done = subprocess.run(command, env=env, capture_output=True, check=False, stdin=stdin)
        return subprocess.CompletedProcess(
            command, done.returncode,
            done.stdout.decode("utf-8", "replace"), done.stderr.decode("utf-8", "replace"),
        )  # fmt: skip


def list_archive(path: Path) -> str | None:
    if not shutil.which("pg_restore"):
        return "not installed"
    done = subprocess.run(
        ["pg_restore", "--list", str(path)], capture_output=True, check=False,
        env={**os.environ, "LC_ALL": "C"},
    )  # fmt: skip
    if done.returncode == 0:
        return None
    return done.stderr.decode("utf-8", "replace").strip().splitlines()[-1][:200]


def psql_can_restrict() -> bool:
    text = subprocess.run(["psql", "--version"], capture_output=True, check=False).stdout.decode()
    match = re.search(r"(\d+)\.(\d+)", text)
    if match is None:
        return False
    major, minor = int(match.group(1)), int(match.group(2))
    return major >= 18 or minor >= _RESTRICT.get(major, 10**6)


def restore(path: Path, backup: Backup, server: Server) -> None:
    report = backup.report
    archive = report.kind == "PostgreSQL archive"
    if not archive and not report.kind.startswith("PostgreSQL dump"):
        report.unchecked.append(
            f"--restore works for one PostgreSQL database, not for: {report.kind}"
        )
        return
    tool = "pg_restore" if archive else "psql"
    if not shutil.which(tool):
        raise RestoreError(f"{tool} is not installed")
    if not archive and not psql_can_restrict():
        raise RestoreError(
            "this psql is too old: a dump could run programs on this machine through it "
            "(CVE-2025-8714). Update the PostgreSQL client"
        )
    if wide := next((r.server_wide for _, r in backup.dumps if r.server_wide), ""):
        report.unchecked.append(f"not restored, because it changes the whole server: {wide}")
        return
    name = f"backupproof_{secrets.token_hex(6)}"
    created = server.run("psql", "-XqAt", "-c", f"CREATE DATABASE {name} TEMPLATE template0")
    if created.returncode != 0:
        raise RestoreError(created.stderr.strip()[:300])
    try:
        if archive:
            with path.open("rb") as file:
                errors = server.run("pg_restore", "-d", name, database=name, stdin=file).stderr
        else:
            errors = _load_plain(path, server, name)
        counted = server.run("psql", "-XqAt", "-F", "\t", database=name, stdin=_COUNT.encode())
        rows = {}
        for line in counted.stdout.splitlines():
            table, _, number = line.rpartition("\t")
            rows[table] = int(number)
    finally:
        server.run("psql", "-Xq", "-c", f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
    _judge(backup, errors, rows, archive)


def _load_plain(path: Path, server: Server, database: str) -> str:
    """psql obeys backslash commands in its input, and one of them starts programs.

    ``\\restrict KEY`` switches them off until somebody gives the key, which the
    dump cannot know. Newer dumps bring such a pair themselves; theirs is left out,
    because it would be refused inside ours.
    """
    process = subprocess.Popen(
        ["psql", "-Xq", "-v", "ON_ERROR_STOP=0"],
        env={**os.environ, **server.env, "PGDATABASE": database, "LC_ALL": "C"},
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )  # fmt: skip
    assert process.stdin and process.stderr
    collected: list[bytes] = []
    errors = process.stderr
    collector = threading.Thread(target=lambda: collected.extend(errors))
    collector.start()
    try:
        process.stdin.write(b"\\restrict " + secrets.token_hex(24).encode() + b"\n")
        with open_unpacked(path) as dump:
            # The pair stands at the start and at the end, on lines of its own.
            for _ in range(40):
                line = dump.readline()
                if not line.startswith(b"\\restrict "):
                    process.stdin.write(line)
            shutil.copyfileobj(dump, process.stdin, CHUNK)
    except BROKEN:
        pass  # psql is gone, or the file is broken, which the reading step has reported
    finally:
        with contextlib.suppress(BrokenPipeError):
            process.stdin.close()
        process.wait()
        collector.join()
    return b"".join(collected).decode("utf-8", "replace")


def _judge(backup: Backup, errors: str, rows: dict[str, int], archive: bool) -> None:
    report = backup.report
    if "backslash commands are restricted" in errors:
        report.add("BP14", Level.CRITICAL, "psql refused a command that stands in the dump")
    roles: set[str] = set()
    real: list[str] = []
    for match in re.finditer(r"(?:ERROR|error): +(.*)", errors):
        if role := re.search(r'role "([^"]+)" does not exist', match.group(1)):
            roles.add(role.group(1))
        else:
            real.append(match.group(1))
    if real:
        report.add("BP12", Level.HIGH, f"{len(real)} errors, the first: {real[0][:200]}")
    if roles:
        report.add("BP13", Level.MEDIUM, ", ".join(sorted(roles)))
    if archive:
        report.unchecked = [u for u in report.unchecked if "--restore" not in u]
    expected = backup.dumps[0][1].rows if backup.dumps else {}
    lost = {t: n for t, n in expected.items() if rows.get(t, 0) != n}
    if lost and not real:
        table, number = next(iter(lost.items()))
        report.add(
            "BP12", Level.HIGH,
            f"table {table}: {number} rows in the dump, "
            f"{rows.get(table, 0)} in the database",
        )  # fmt: skip
    report.done.append(
        f"restored into an empty database: {len(rows)} tables, {sum(rows.values())} rows"
    )
