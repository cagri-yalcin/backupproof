from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from backupproof.cli import main
from backupproof.model import RULES
from tests.conftest import DUMP, Tar, set_age

ROOT = Path(__file__).parent.parent


@pytest.fixture(autouse=True)
def no_server(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BACKUPPROOF_RESTORE", raising=False)


def test_exit_codes(make_tar: Tar, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good = make_tar({"a.txt": b"x"})
    assert main(["check", str(good)]) == 0
    assert "No problem found" in capsys.readouterr().out
    cut = tmp_path / "cut.tar"
    cut.write_bytes(good.read_bytes()[:600])
    assert main(["check", str(cut), str(good)]) == 1
    unknown = tmp_path / "x.bin"
    unknown.write_bytes(b"\x01\x02")
    assert main(["check", str(unknown)]) == 2
    assert "Not proven" in capsys.readouterr().out
    assert main(["check", str(tmp_path / "missing")]) == 2
    empty = tmp_path / "empty"
    empty.mkdir()
    assert main(["check", str(empty)]) == 2


def test_fail_on(make_tar: Tar) -> None:
    path = str(make_tar({"x.pdf": b"<html>"}))
    assert main(["check", path]) == 0
    assert main(["check", path, "--fail-on", "medium"]) == 1


def test_a_folder_with_a_night_that_failed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = tmp_path / "b"
    folder.mkdir()
    for day in range(1, 5):
        path = folder / f"shop-{day}.sql"
        path.write_bytes(DUMP if day < 4 else DUMP[:150])
        set_age(path, (5 - day) * 24)
    assert main(["check", str(folder), "--max-age", "26h", "--format", "json"]) == 1
    (report,) = json.loads(capsys.readouterr().out)
    assert report["path"].endswith("shop-4.sql") and report["verdict"] == "bad"
    assert {f["code"] for f in report["findings"]} == {"BP04", "BP05"}


def test_manifest_and_back(
    make_tar: Tar, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = tmp_path / "live"
    folder.mkdir()
    (folder / "ş.txt").write_bytes(b"hello")
    assert main(["manifest", str(folder)]) == 0
    manifest = tmp_path / "m"
    manifest.write_text(capsys.readouterr().out, encoding="utf-8")
    archive = str(make_tar({"live/ş.txt": b"hello"}))
    assert main(["check", archive, "--manifest", str(manifest)]) == 0
    assert main(["check", archive, "--compare", str(folder), "--expect", "*.txt"]) == 0
    assert main(["check", archive, "--expect", "*.doc"]) == 1
    assert main(["check", archive, "--compare", str(tmp_path / "nowhere")]) == 2


def test_a_name_cannot_steer_the_terminal(
    make_tar: Tar, capsys: pytest.CaptureFixture[str]
) -> None:
    main(["check", str(make_tar({"../\x1b[2J\u202ex": b"x"}))])
    assert "\x1b" not in (out := capsys.readouterr().out) and "\u202e" not in out


@pytest.mark.parametrize("argument", ["--max-age=3", "--max-size=10", "--fail-on=none"])
def test_bad_arguments(argument: str) -> None:
    with pytest.raises(SystemExit) as stop:
        main(["check", "x", argument])
    assert stop.value.code == 2


def test_the_password_does_not_reach_the_output(
    make_tar: Tar, capsys: pytest.CaptureFixture[str]
) -> None:
    path = str(make_tar({"a": b"x"}))
    assert main(["check", path, "--restore", "mysql://u:hunter2@h/d"]) == 2
    captured = capsys.readouterr()
    assert "hunter2" not in captured.out + captured.err


def test_the_readme_lists_every_rule(capsys: pytest.CaptureFixture[str]) -> None:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert set(re.findall(r"^\| (BP\d\d) ", text, re.M)) == set(RULES)
    assert main(["rules"]) == 0
    assert capsys.readouterr().out.count("Fix:") == len(RULES)
