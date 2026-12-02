"""CLI tests: skeleton behaviour (M0) and the ``scan`` command (M1)."""

from __future__ import annotations

import os
import re
import runpy
import subprocess
import sys
from pathlib import Path

import pytest

from bookish_qa import __version__
from bookish_qa import cli as cli_module
from bookish_qa.cli import EXIT_FINDINGS, EXIT_INPUT, EXIT_OK, EXIT_USAGE, build_parser, main

from .conftest import make_tree

PEP440_DEV = re.compile(r"^\d+\.\d+\.\d+(\.dev\d+)?$")


def test_version_is_pep440() -> None:
    assert PEP440_DEV.match(__version__)


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == EXIT_OK
    assert capsys.readouterr().out.strip() == f"bookish-qa {__version__}"


def test_no_arguments_prints_help_and_is_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == EXIT_USAGE
    out = capsys.readouterr().out
    assert "read-only" in out
    assert "scan" in out


def test_unknown_argument_is_usage_error() -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--no-such-flag"])
    assert exc.value.code == EXIT_USAGE


def test_invalid_fail_on_is_usage_error() -> None:
    with pytest.raises(SystemExit) as exc:
        main(["scan", ".", "--fail-on", "bogus"])
    assert exc.value.code == EXIT_USAGE


def test_scan_requires_path() -> None:
    with pytest.raises(SystemExit) as exc:
        main(["scan"])
    assert exc.value.code == EXIT_USAGE


def test_parser_program_name() -> None:
    assert build_parser().prog == "bookish-qa"


# -- scan --------------------------------------------------------------------------------------


def test_scan_clean_directory(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    make_tree(tmp_path, {"a.txt": b"x"})
    assert main(["scan", str(tmp_path)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "No findings." in out
    assert "Result: PASS" in out


def test_scan_exit_codes_follow_fail_on(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    make_tree(tmp_path, {"empty.txt": b""})  # one warning only
    assert main(["scan", str(tmp_path)]) == EXIT_OK
    assert main(["scan", str(tmp_path), "--fail-on", "error"]) == EXIT_OK
    assert main(["scan", str(tmp_path), "--fail-on", "warning"]) == EXIT_FINDINGS
    assert main(["scan", str(tmp_path), "--fail-on", "info"]) == EXIT_FINDINGS
    assert main(["scan", str(tmp_path), "--fail-on", "never"]) == EXIT_OK
    capsys.readouterr()


def test_scan_error_finding_fails_by_default(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    make_tree(tmp_path, {".env": b"TOKEN=abc"})
    assert main(["scan", str(tmp_path)]) == EXIT_FINDINGS
    out = capsys.readouterr().out
    assert "TOKEN" not in out
    assert main(["scan", str(tmp_path), "--fail-on", "never"]) == EXIT_OK


def test_scan_missing_path_is_input_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["scan", str(tmp_path / "nope")]) == EXIT_INPUT
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "cannot access scan path" in captured.err
    assert str(tmp_path) not in captured.err


def test_scan_file_path_is_input_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = tmp_path / "a.zip"
    f.write_bytes(b"x")
    assert main(["scan", str(f)]) == EXIT_INPUT
    assert "not a ZIP archive" in capsys.readouterr().err


def test_internal_error_maps_to_exit_3(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(*_a: object) -> None:
        raise RuntimeError("/private/path/leak")

    monkeypatch.setattr(cli_module, "scan_path", boom)
    monkeypatch.delenv("BOOKISH_QA_DEBUG", raising=False)
    assert main(["scan", "."]) == EXIT_INPUT
    err = capsys.readouterr().err
    assert "internal error (RuntimeError)" in err
    assert "/private/path/leak" not in err
    assert "Traceback" not in err


def test_debug_env_prints_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(*_a: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(cli_module, "scan_path", boom)
    monkeypatch.setenv("BOOKISH_QA_DEBUG", "1")
    assert main(["scan", "."]) == EXIT_INPUT
    assert "Traceback" in capsys.readouterr().err


def test_scan_does_not_write_anything(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from .conftest import read_only_guard, snapshot

    root = tmp_path / "t"
    make_tree(root, {"a/b.txt": b"x", ".env": b"s"})
    before = snapshot(root)
    with read_only_guard():
        code = main(["scan", str(root)])
    assert code == EXIT_FINDINGS
    assert snapshot(root) == before
    capsys.readouterr()


# -- module / subprocess entry points -----------------------------------------------------------


def test_python_dash_m_in_process(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["bookish-qa", "--version"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("bookish_qa", run_name="__main__")
    assert exc.value.code == EXIT_OK
    assert __version__ in capsys.readouterr().out


def _run(
    *args: str, env_extra: dict[str, str] | None = None, isolated: bool = True
) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, **(env_extra or {})}
    flags = ["-I"] if isolated else []  # -I ignores PYTHON* environment variables
    return subprocess.run(
        [sys.executable, *flags, "-m", "bookish_qa", *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
        env=env,
    )


def test_python_dash_m_subprocess_version() -> None:
    result = _run("--version")
    assert result.returncode == EXIT_OK
    assert result.stdout.strip() == f"bookish-qa {__version__}"


def test_subprocess_scan_end_to_end(tmp_path: Path) -> None:
    make_tree(tmp_path, {"a.txt": b"", ".DS_Store": b"x"})
    result = _run("scan", str(tmp_path))
    assert result.returncode == EXIT_OK  # warnings only
    assert "BQ001  a.txt" in result.stdout
    assert "BQ004  .DS_Store" in result.stdout
    assert str(tmp_path) not in result.stdout
    assert result.stderr == ""


def test_unencodable_names_do_not_crash_the_report(tmp_path: Path) -> None:
    make_tree(tmp_path, {"café.txt": b""})
    result = _run("scan", str(tmp_path), env_extra={"PYTHONIOENCODING": "ascii"}, isolated=False)
    assert result.returncode == EXIT_OK
    assert "caf\\xe9.txt" in result.stdout


def test_scan_zip_clean_and_hostile(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from .zipbuilder import Member, build_zip

    clean = tmp_path / "clean.zip"
    clean.write_bytes(build_zip([Member("a.txt", b"hello")]))
    assert main(["scan", str(clean)]) == EXIT_OK
    assert "Target: clean.zip (zip)" in capsys.readouterr().out

    hostile = tmp_path / "hostile.zip"
    hostile.write_bytes(build_zip([Member("../evil.txt", b"x")]))
    assert main(["scan", str(hostile)]) == EXIT_FINDINGS
    out = capsys.readouterr().out
    assert "BQ100" in out and str(tmp_path) not in out
    assert main(["scan", str(hostile), "--fail-on", "never"]) == EXIT_OK
    assert not (tmp_path.parent / "evil.txt").exists()
