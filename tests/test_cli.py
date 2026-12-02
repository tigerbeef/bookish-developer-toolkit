"""Smoke tests for the M0 CLI skeleton."""

from __future__ import annotations

import re
import runpy
import subprocess
import sys

import pytest

from bookish_qa import __version__
from bookish_qa.cli import EXIT_OK, EXIT_USAGE, build_parser, main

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
    assert "read-only" in capsys.readouterr().out


def test_unknown_argument_is_usage_error() -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--no-such-flag"])
    assert exc.value.code == EXIT_USAGE


def test_parser_program_name() -> None:
    assert build_parser().prog == "bookish-qa"


def test_python_dash_m_in_process(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["bookish-qa", "--version"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("bookish_qa", run_name="__main__")
    assert exc.value.code == EXIT_OK
    assert __version__ in capsys.readouterr().out


def test_python_dash_m_subprocess() -> None:
    result = subprocess.run(
        [sys.executable, "-I", "-m", "bookish_qa", "--version"],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == EXIT_OK
    assert result.stdout.strip() == f"bookish-qa {__version__}"
