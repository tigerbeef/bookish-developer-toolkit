"""The shipped examples and every documented command must keep working (M6).

* ``examples/`` (a clean bundle, a configuration, a generator for flawed bundles, a CI workflow)
  is exercised through the real CLI.
* Every ``bookish-qa ...`` command shown in a fenced code block of the README or ``docs/`` must be
  accepted by the real argument parser, so documentation cannot drift from the CLI.
"""

from __future__ import annotations

import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from bookish_qa import cli

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def _run(args: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = cli.main(args)
    out, err = capsys.readouterr()
    return code, out, err


def test_clean_bundle_passes_with_the_example_configuration(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, out, _ = _run(
        ["scan", str(EXAMPLES / "clean-bundle"), "--config", str(EXAMPLES / "bookish-qa.toml")],
        capsys,
    )
    assert code == 0, out
    assert "Inspection: complete" in out
    assert "No findings." in out


def test_example_configuration_enforces_its_requirements(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    product = tmp_path / "p"
    product.mkdir()
    (product / "notes.pdf").write_bytes(b"x")  # no README, no licence, not an allowed type
    code, out, _ = _run(
        ["scan", str(product), "--config", str(EXAMPLES / "bookish-qa.toml"), "--format", "json"],
        capsys,
    )
    ids = {f["rule_id"] for f in json.loads(out)["findings"]}
    assert code == 1
    assert {"BQ003", "BQ006"} <= ids


def test_clean_bundle_manifest_round_trip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest = tmp_path / "manifest.json"
    bundle = str(EXAMPLES / "clean-bundle")
    code, out, _ = _run(["manifest", "generate", bundle, "--output", str(manifest)], capsys)
    assert code == 0, out
    code, out, _ = _run(["scan", bundle, "--manifest", str(manifest), "--require-complete"], capsys)
    assert code == 0, out


def _make_flawed(tmp_path: Path) -> tuple[Path, Path]:
    dest, zip_path = tmp_path / "flawed", tmp_path / "flawed.zip"
    subprocess.run(
        [
            sys.executable,
            "-I",
            str(EXAMPLES / "make_flawed_bundle.py"),
            str(dest),
            "--zip",
            str(zip_path),
        ],
        check=True,
        capture_output=True,
    )
    return dest, zip_path


def test_flawed_bundle_shows_the_documented_rules(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dest, zip_path = _make_flawed(tmp_path)
    code, out, _ = _run(["scan", str(dest), "--format", "json"], capsys)
    ids = {f["rule_id"] for f in json.loads(out)["findings"]}
    assert code == 1  # the .env file is an error
    assert {"BQ001", "BQ002", "BQ004", "BQ005"} <= ids
    code, out, _ = _run(["scan", str(zip_path), "--format", "json"], capsys)
    ids = {f["rule_id"] for f in json.loads(out)["findings"]}
    assert code == 1
    assert {"BQ008", "BQ100", "BQ105"} <= ids


def test_flawed_bundle_generator_never_overwrites(tmp_path: Path) -> None:
    dest, zip_path = _make_flawed(tmp_path)
    again = subprocess.run(
        [sys.executable, "-I", str(EXAMPLES / "make_flawed_bundle.py"), str(dest)],
        capture_output=True,
        text=True,
    )
    assert again.returncode == 3
    assert "already exists" in again.stderr
    assert zip_path.exists()


def test_github_actions_example_is_pinned_and_minimal() -> None:
    text = (EXAMPLES / "github-actions" / "bookish-qa.yml").read_text(encoding="utf-8")
    uses = re.findall(r"^\s*-?\s*uses:\s*(\S+)", text, re.M)
    assert uses
    for ref in uses:
        assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", ref), f"not pinned to a full SHA: {ref}"
    assert re.search(r"^permissions:\s*\n\s+contents: read\s*$", text, re.M)
    assert "pull_request_target" not in text
    assert "${{ secrets." not in text
    assert "persist-credentials: false" in text


_COMMAND = re.compile(
    r"^(?:\$ )?(?:\.?[\w\\/.]*?[\\/])?(?:bookish-qa|python -m bookish_qa)\s+(.*)$"
)


def _documented_commands() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    files = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
    for path in files:
        in_block = False
        for raw in path.read_text(encoding="utf-8").splitlines():
            if raw.strip().startswith("```"):
                in_block = not in_block
                continue
            if not in_block:
                continue
            line = raw.strip()
            m = _COMMAND.match(line)
            if not m:
                continue
            cmd = re.split(r"\s+(?:\||>|#)\s*", m.group(1), maxsplit=1)[0].rstrip("\\ ")
            if any(ch in cmd for ch in "[]") or "..." in cmd or cmd.startswith("COMMAND"):
                continue  # usage synopses, not runnable commands
            found.append((f"{path.name}: {line}", cmd))
    return found


def test_documented_commands_were_found() -> None:
    assert len(_documented_commands()) >= 20


@pytest.mark.parametrize(("where", "cmd"), _documented_commands())
def test_documented_command_is_accepted_by_the_parser(where: str, cmd: str) -> None:
    argv = shlex.split(cmd.replace("\\", "/"))
    try:
        cli.build_parser().parse_args(argv)
    except SystemExit as exc:  # --help / --version exit 0; anything else is a documentation bug
        if exc.code != 0:
            pytest.fail(f"documented command rejected: {where}")
