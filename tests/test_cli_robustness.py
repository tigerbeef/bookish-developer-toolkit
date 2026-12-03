"""CLI robustness regressions found in the M6 audit.

D-1: a reader that closes the pipe early (``bookish-qa scan x | head``) used to produce
"internal error (BrokenPipeError); please report it" - a bug report for ordinary shell use.
D-2: Ctrl-C used to print a Python traceback.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

import pytest

from bookish_qa import cli


def _raise(exc: BaseException) -> object:
    def inner(_args: argparse.Namespace) -> int:
        raise exc

    return inner


def test_closed_pipe_is_a_quiet_documented_failure_not_an_internal_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "_run_scan", _raise(BrokenPipeError()))
    monkeypatch.setattr(cli, "_silence_stdout", lambda: None)  # keep pytest's own stdout intact
    code = cli.main(["scan", str(tmp_path)])
    err = capsys.readouterr().err
    assert code == cli.EXIT_INPUT
    assert "internal error" not in err
    assert "output closed before the report was written" in err
    assert "Traceback" not in err


def test_ctrl_c_exits_130_without_a_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "_run_scan", _raise(KeyboardInterrupt()))
    code = cli.main(["scan", str(tmp_path)])
    err = capsys.readouterr().err
    assert code == cli.EXIT_INTERRUPTED == 130
    assert err == "bookish-qa: interrupted\n"


def test_unexpected_errors_still_map_to_exit_3(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "_run_scan", _raise(RuntimeError("boom with /secret/path")))
    assert cli.main(["scan", str(tmp_path)]) == cli.EXIT_INPUT
    err = capsys.readouterr().err
    assert "internal error (RuntimeError)" in err
    assert "/secret/path" not in err  # the exception text is never echoed


@pytest.mark.parametrize("fmt", ["text", "json", "markdown"])
def test_real_closed_pipe_never_reports_an_internal_error(tmp_path: Path, fmt: str) -> None:
    product = tmp_path / "p"
    product.mkdir()
    for i in range(3000):  # enough findings that the report is larger than a pipe buffer
        (product / f"empty{i}.txt").touch()
    proc = subprocess.Popen(
        [sys.executable, "-m", "bookish_qa", "scan", str(product), "--format", fmt],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None
    assert proc.stderr is not None
    proc.stdout.read(10)
    proc.stdout.close()
    err = proc.stderr.read().decode(errors="replace")
    proc.stderr.close()
    rc = proc.wait(timeout=120)
    assert "internal error" not in err
    assert "Traceback" not in err
    assert rc in (0, cli.EXIT_INPUT)  # 0 only if the report fit in the pipe before it closed
