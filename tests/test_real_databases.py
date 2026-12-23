"""Dumps written by the real programs. Skipped where the servers are missing.

BACKUPPROOF_TEST_POSTGRES=postgresql://user:pw@host:port/postgres
BACKUPPROOF_TEST_MYSQL=root:pw@127.0.0.1:3306
"""

from __future__ import annotations

import gzip
import os
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

from backupproof import postgres
from backupproof.model import Report
from backupproof.reading import read_backup
from tests.conftest import codes

POSTGRES = os.environ.get("BACKUPPROOF_TEST_POSTGRES", "")
MYSQL = os.environ.get("BACKUPPROOF_TEST_MYSQL", "")
needs_postgres = pytest.mark.skipif(not POSTGRES, reason="no PostgreSQL server")
needs_mysql = pytest.mark.skipif(not MYSQL, reason="no MySQL server")

SCHEMA = r"""
CREATE SCHEMA audit;
CREATE TABLE customers (id int PRIMARY KEY, name text);
CREATE TABLE "Orders" (id int PRIMARY KEY, customer int REFERENCES customers, note text);
CREATE TABLE audit.log (t text);
CREATE TABLE void (x int);
INSERT INTO customers SELECT g, 'c' || g FROM generate_series(1, 300) g;
INSERT INTO "Orders"
  SELECT g, 1 + g % 300, E'back\\slash\nCREATE DATABASE no;\n\\! no' FROM generate_series(1, 500) g;
INSERT INTO audit.log VALUES ('x');
"""


@pytest.fixture(scope="module")
def server() -> Iterator[postgres.Server]:
    server = postgres.Server.parse(POSTGRES)
    server.run("psql", "-Xqc", "DROP DATABASE IF EXISTS bp_shop WITH (FORCE)")
    assert server.run("psql", "-Xqc", "CREATE DATABASE bp_shop").returncode == 0
    made = server.run("psql", "-Xq", database="bp_shop", stdin=SCHEMA.encode())
    assert made.stderr == ""
    yield server
    server.run("psql", "-Xqc", "DROP DATABASE bp_shop WITH (FORCE)")


def dump(server: postgres.Server, path: Path, *options: str) -> Path:
    done = server.run("pg_dump", *options, "-f", str(path), database="bp_shop")
    assert done.returncode == 0, done.stderr
    return path


def restored(path: Path, server: postgres.Server) -> Report:
    backup = read_backup(path, limit=1 << 40)
    postgres.restore(path, backup, server)
    left = server.run("psql", "-XqAtc", "SELECT datname FROM pg_database")
    assert "backupproof_" not in left.stdout
    return backup.report


@needs_postgres
@pytest.mark.parametrize("options", [(), ("-Fc",)], ids=["plain", "custom"])
def test_a_real_dump_is_restored_and_counted(
    server: postgres.Server, tmp_path: Path, options: tuple[str, ...]
) -> None:
    report = restored(dump(server, tmp_path / "shop.sql", *options), server)
    assert codes(report) == [] and report.unchecked == []
    assert "restored into an empty database: 4 tables, 801 rows" in report.done


@needs_postgres
def test_a_dump_with_insert_statements(server: postgres.Server, tmp_path: Path) -> None:
    path = dump(server, tmp_path / "a.sql", "--inserts", "-T", '"Orders"')
    report = restored(path, server)
    assert codes(report) == [] and "3 tables, 301 rows" in report.done[-1]
    # Text of several lines looks like a statement here. Better not loaded than wrong.
    report = restored(dump(server, tmp_path / "b.sql", "--inserts"), server)
    assert "CREATE DATABASE no" in report.unchecked[0]


@needs_postgres
def test_a_compressed_dump(server: postgres.Server, tmp_path: Path) -> None:
    plain = dump(server, tmp_path / "shop.sql")
    packed = tmp_path / "shop.sql.gz"
    packed.write_bytes(gzip.compress(plain.read_bytes()))
    assert codes(restored(packed, server)) == []


@needs_postgres
def test_an_owner_who_does_not_exist_here(server: postgres.Server, tmp_path: Path) -> None:
    path = dump(server, tmp_path / "shop.sql")
    user = server.env["PGUSER"].encode()
    path.write_bytes(path.read_bytes().replace(b"OWNER TO " + user, b"OWNER TO webapp"))
    report = restored(path, server)
    assert codes(report) == ["BP13"] and report.findings[0].evidence == "webapp"


@needs_postgres
def test_a_dump_that_ends_early(server: postgres.Server, tmp_path: Path) -> None:
    path = dump(server, tmp_path / "shop.sql")
    data = path.read_bytes()
    path.write_bytes(data[: data.index(b"ALTER TABLE ONLY")])
    assert "BP05" in codes(restored(path, server))


@needs_postgres
def test_a_cut_custom_archive(server: postgres.Server, tmp_path: Path) -> None:
    path = dump(server, tmp_path / "shop.dump", "-Fc")
    path.write_bytes(path.read_bytes()[:-3000])
    assert codes(restored(path, server)) != []


@needs_postgres
def test_a_dump_cannot_start_a_program(server: postgres.Server, tmp_path: Path) -> None:
    """First the proof that plain psql obeys, then that it does not here."""
    proof = tmp_path / "started"
    lines = dump(server, tmp_path / "a.sql").read_bytes().splitlines(keepends=True)
    old_style = [x for x in lines if not x.startswith((b"\\restrict", b"\\unrestrict"))]
    evil = tmp_path / "evil.sql"
    evil.write_bytes(
        b"".join(
            [
                *old_style[:4],
                b"SELECT 1 \\! touch " + str(proof).encode() + b"\n;\n",
                *old_style[4:],
            ]
        )
    )

    server.run("psql", "-Xqc", "CREATE DATABASE bp_evil")
    server.run("psql", "-Xq", database="bp_evil", stdin=evil.read_bytes())
    server.run("psql", "-Xqc", "DROP DATABASE bp_evil WITH (FORCE)")
    assert proof.exists()

    proof.unlink()
    assert "BP14" in codes(restored(evil, server))
    assert not proof.exists()


@needs_postgres
def test_a_dump_that_drops_a_database_is_not_loaded(
    server: postgres.Server, tmp_path: Path
) -> None:
    path = dump(server, tmp_path / "shop.sql", "-C", "-c")
    report = restored(path, server)
    assert "changes the whole server: DROP DATABASE" in report.unchecked[0]
    assert "bp_shop" in server.run("psql", "-XqAtc", "SELECT datname FROM pg_database").stdout


@needs_postgres
def test_a_wrong_password_is_no_finding(server: postgres.Server, tmp_path: Path) -> None:
    path = dump(server, tmp_path / "shop.sql")
    closed = postgres.Server({**server.env, "PGPORT": "1"})
    with pytest.raises(postgres.RestoreError):
        postgres.restore(path, read_backup(path, limit=1 << 40), closed)


@needs_mysql
@pytest.mark.parametrize("tool", ["mysqldump", "mariadb-dump"])
def test_real_mysql_dumps(tmp_path: Path, tool: str) -> None:
    if not shutil.which(tool):
        pytest.skip(f"no {tool}")
    login, address = MYSQL.rsplit("@", 1)
    user, _, password = login.partition(":")
    host, _, port = address.partition(":")
    base = [f"-u{user}", f"-h{host}", f"-P{port}", "--protocol=tcp"]
    env = {**os.environ, "MYSQL_PWD": password}
    client = shutil.which("mysql") or shutil.which("mariadb")
    assert client
    setup = (
        "DROP DATABASE IF EXISTS bp_shop; CREATE DATABASE bp_shop; USE bp_shop;"
        "CREATE TABLE a (id int); INSERT INTO a VALUES (1),(2); CREATE TABLE b (id int);"
    )
    subprocess.run([client, *base], env=env, input=setup.encode(), check=True)
    done = subprocess.run([tool, *base, "bp_shop"], env=env, capture_output=True, check=True)
    path = tmp_path / "shop.sql"
    path.write_bytes(done.stdout)
    report = read_backup(path, limit=1 << 40).report
    assert codes(report) == [] and "2 tables, 1 of them with data" in report.done[-1]
    path.write_bytes(done.stdout[: done.stdout.rindex(b"-- Dump completed")])
    assert codes(read_backup(path, limit=1 << 40).report) == ["BP05"]
    refused = subprocess.run(
        [tool, *base, "no_such_database"], env=env, check=False,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )  # fmt: skip
    path.write_bytes(refused.stdout)
    assert codes(read_backup(path, limit=1 << 40).report) == ["BP05"]
