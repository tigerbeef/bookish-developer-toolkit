"""M5 CLI tests: --format, --output, the schema command, exit codes and privacy of reports."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from bookish_qa import __version__
from bookish_qa.cli import EXIT_FINDINGS, EXIT_INPUT, EXIT_OK, EXIT_USAGE, main
from bookish_qa.reporting.schema import report_schema_text

from .conftest import make_symlink, make_tree
from .schema_check import validate
from .zipbuilder import Member, build_zip

SCHEMA = json.loads(report_schema_text())


def _strip_spans(markdown: str) -> str:
    """Remove every Markdown code span (matching backtick fences) from ``markdown``."""
    ticks = re.compile(r"`+")
    out: list[str] = []
    pos = 0
    while pos < len(markdown):
        opening = ticks.match(markdown, pos)
        if opening is None:
            out.append(markdown[pos])
            pos += 1
            continue
        fence = opening.group(0)
        end = opening.end()
        while True:
            run = ticks.search(markdown, end)
            assert run is not None, "unterminated code span"
            end = run.end()
            if run.group(0) == fence:
                break
        pos = end
    return "".join(out)


def _product(tmp_path: Path) -> Path:
    root = tmp_path / "product"
    make_tree(root, {"README.md": b"hello", "empty.txt": b"", ".env": b"SECRET=1"})
    return root


def _run(capsys: pytest.CaptureFixture[str], *argv: str | Path) -> tuple[int, str, str]:
    code = main([str(a) for a in argv])
    out = capsys.readouterr()
    return code, out.out, out.err


# --- stdout formats ----------------------------------------------------------------------------


def test_default_format_is_unchanged_text(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = _run(capsys, "scan", _product(tmp_path))
    assert code == EXIT_FINDINGS  # .env is an error
    assert out.startswith(f"Bookish QA {__version__}\nTarget: product (directory)\n")
    assert "Result: FAIL (fail-on: error)" in out


def test_json_stdout_is_only_valid_schema_conformant_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = _run(capsys, "scan", _product(tmp_path), "--format", "json")
    assert code == EXIT_FINDINGS and err == ""
    report = json.loads(out)  # nothing but the document on stdout
    assert validate(report, SCHEMA) == []
    assert report["target"] == {"name": "product", "kind": "directory"}
    assert report["summary"]["errors"] == 1 and report["summary"]["warnings"] == 1
    assert report["result"] == {
        "fail_on": "error",
        "require_complete": False,
        "passed": False,
        "exit_code": 1,
    }
    assert [f["rule_id"] for f in report["findings"]] == ["BQ004", "BQ001"]


def test_markdown_stdout(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(capsys, "scan", _product(tmp_path), "--format", "markdown")
    assert code == EXIT_FINDINGS
    assert out.startswith("# Bookish QA report\n")
    assert "**BQ004** `.env`" in out


@pytest.mark.parametrize("fmt", ["text", "json", "markdown"])
@pytest.mark.parametrize(
    ("extra", "expected"),
    [
        ((), EXIT_FINDINGS),
        (("--fail-on", "never"), EXIT_OK),
        (("--fail-on", "info"), EXIT_FINDINGS),
    ],
)
def test_exit_code_is_independent_of_the_format(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    fmt: str,
    extra: tuple[str, ...],
    expected: int,
) -> None:
    code, _, _ = _run(capsys, "scan", _product(tmp_path), "--format", fmt, *extra)
    assert code == expected


def test_json_exit_code_field_matches_process_exit_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / "clean"
    make_tree(root, {"README.md": b"x"})
    code, out, _ = _run(capsys, "scan", root, "--format", "json")
    report = json.loads(out)
    assert code == EXIT_OK and report["result"]["exit_code"] == 0 and report["result"]["passed"]
    assert report["findings"] == [] and report["summary"]["by_rule"] == {}


def test_incomplete_inspection_is_explicit_and_gates_with_require_complete(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    archive = tmp_path / "enc.zip"
    archive.write_bytes(build_zip([Member("secret.txt", b"data", flags=0x801)]))
    code, out, _ = _run(capsys, "scan", archive, "--format", "json", "--fail-on", "never")
    report = json.loads(out)
    assert code == EXIT_OK
    assert report["inspection"]["complete"] is False
    assert any("encrypted" in r for r in report["inspection"]["incomplete_reasons"])
    assert report["result"]["passed"] is True  # the gate passed, yet the report says incomplete
    code, out, _ = _run(
        capsys, "scan", archive, "--format", "json", "--fail-on", "never", "--require-complete"
    )
    assert code == EXIT_FINDINGS
    assert json.loads(out)["result"] == {
        "fail_on": "never",
        "require_complete": True,
        "passed": False,
        "exit_code": 1,
    }


def test_manifest_section_in_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = _product(tmp_path)
    manifest = tmp_path / "m.json"
    assert main(["manifest", "generate", str(root), "--output", str(manifest)]) == EXIT_OK
    capsys.readouterr()
    code, out, _ = _run(capsys, "scan", root, "--manifest", manifest, "--format", "json")
    report = json.loads(out)
    assert validate(report, SCHEMA) == []
    assert report["manifest"] == {"status": "loaded", "declared_files": 3}
    assert code == EXIT_FINDINGS  # the .env finding; the manifest itself verifies cleanly
    assert not {"BQ202", "BQ203", "BQ204", "BQ205"} & set(report["summary"]["by_rule"])
    code, out, _ = _run(
        capsys, "scan", root, "--manifest", tmp_path / "none.json", "--format", "json"
    )
    report = json.loads(out)
    assert report["manifest"] == {"status": "missing", "declared_files": None}
    assert report["inspection"]["complete"] is False
    assert "BQ200" in report["summary"]["by_rule"]


# --- --output ----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("fmt", "head"), [("json", "{"), ("markdown", "# Bookish"), ("text", "Bookish QA")]
)
def test_output_writes_a_new_file_and_nothing_else_to_stdout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], fmt: str, head: str
) -> None:
    target = tmp_path / "report.out"
    code, out, err = _run(capsys, "scan", _product(tmp_path), "--format", fmt, "--output", target)
    assert code == EXIT_FINDINGS and err == ""
    assert out == f"Wrote {fmt} report to report.out (result: FAIL)\n"
    data = target.read_bytes()
    assert data.decode("utf-8").startswith(head)
    assert b"\r" not in data
    assert sorted(p.name for p in tmp_path.iterdir()) == ["product", "report.out"]  # no temp file


def test_output_file_equals_what_stdout_would_have_shown(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _product(tmp_path)
    _, shown, _ = _run(capsys, "scan", root, "--format", "json")
    target = tmp_path / "r.json"
    _run(capsys, "scan", root, "--format", "json", "--output", target)
    assert target.read_text(encoding="utf-8") == shown


def test_output_never_overwrites(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "keep.json"
    target.write_text("precious", encoding="utf-8")
    code, out, err = _run(
        capsys, "scan", _product(tmp_path), "--format", "json", "--output", target
    )
    assert code == EXIT_INPUT and out == ""
    assert "nothing is overwritten" in err
    assert target.read_text(encoding="utf-8") == "precious"


def test_output_inside_the_scanned_directory_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _product(tmp_path)
    code, _, err = _run(capsys, "scan", root, "--output", root / "report.txt")
    assert code == EXIT_INPUT and "inside the scanned directory" in err
    assert not (root / "report.txt").exists()


def test_output_over_the_scanned_archive_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    archive = tmp_path / "a.zip"
    original = build_zip([Member("a.txt", b"x")])
    archive.write_bytes(original)
    code, _, err = _run(capsys, "scan", archive, "--output", archive)
    assert code == EXIT_INPUT and err
    assert archive.read_bytes() == original


def test_output_directory_is_never_created(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, err = _run(capsys, "scan", _product(tmp_path), "--output", tmp_path / "no" / "r.txt")
    assert code == EXIT_INPUT and "never created" in err
    assert not (tmp_path / "no").exists()


def test_input_errors_still_exit_3_and_write_no_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "r.json"
    code, out, err = _run(
        capsys, "scan", tmp_path / "missing", "--format", "json", "--output", target
    )
    assert code == EXIT_INPUT and out == "" and err
    assert not target.exists()


# --- usage ---------------------------------------------------------------------------------------


def test_unknown_format_is_a_usage_error(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["scan", ".", "--format", "xml"])
    assert exc.value.code == EXIT_USAGE
    assert "invalid choice" in capsys.readouterr().err


def test_help_documents_formats_output_and_exit_codes(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["scan", "--help"])
    scan_help = " ".join(capsys.readouterr().out.split())
    for needle in ("--format {text,json,markdown}", "--output FILE", "nothing is overwritten"):
        assert needle in scan_help, needle
    with pytest.raises(SystemExit):
        main(["--help"])
    top = capsys.readouterr().out
    for needle in ("examples:", "exit codes:", "bookish-qa schema", "--format json"):
        assert needle in top


def test_schema_command_prints_the_packaged_schema(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = _run(capsys, "schema")
    assert code == EXIT_OK
    assert out == report_schema_text()
    assert json.loads(out)["properties"]["schema"]["const"] == "bookish-qa-report"


# --- privacy and hostile names -------------------------------------------------------------------


@pytest.mark.parametrize("fmt", ["text", "json", "markdown"])
def test_reports_never_disclose_local_paths_or_contents(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], fmt: str
) -> None:
    root = _product(tmp_path)
    manifest = tmp_path / "manifest-location.json"
    config = tmp_path / "settings-location.toml"
    config.write_text('schema_version = 1\n[manifest]\npath = "manifest-location.json"\n', "utf-8")
    code, out, err = _run(
        capsys, "scan", root, "--format", fmt, "--manifest", manifest, "--config", config
    )
    assert code in (EXIT_FINDINGS, EXIT_OK, EXIT_USAGE)
    blob = out + err
    for secret in (
        str(tmp_path),
        tmp_path.name,
        "manifest-location",
        "settings-location",
        "SECRET=1",
    ):
        assert secret not in blob, secret
    assert re.search(r"[A-Za-z]:\\|/(home|Users|tmp|var)/", blob) is None


def test_hostile_names_in_a_zip_are_inert_in_every_format(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    hostile = "x\x1b[2J\n# Injected\u202e|`<b>.txt"
    archive = tmp_path / "h.zip"
    archive.write_bytes(build_zip([Member(hostile, b""), Member("ok.txt", b"1")]))
    for fmt in ("text", "json", "markdown"):
        _, out, _ = _run(capsys, "scan", archive, "--format", fmt, "--fail-on", "never")
        assert "\x1b" not in out and "\u202e" not in out and "\r" not in out
        assert "\n# Injected" not in out
        if fmt == "markdown":
            assert "<b>" not in _strip_spans(out)
        if fmt == "json":
            out.encode("ascii")
            assert validate(json.loads(out), SCHEMA) == []


@pytest.mark.parametrize("fmt", ["text", "json", "markdown"])
def test_scan_without_output_creates_nothing_and_leaves_the_product_untouched(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], fmt: str
) -> None:
    root = _product(tmp_path)

    def snapshot() -> list[tuple[str, int, bytes | None]]:
        return sorted(
            (
                str(p.relative_to(tmp_path)),
                p.stat().st_mtime_ns,
                p.read_bytes() if p.is_file() else None,
            )
            for p in [tmp_path, *tmp_path.rglob("*")]
        )

    before = snapshot()
    _run(capsys, "scan", root, "--format", fmt)
    assert snapshot() == before


def test_scan_with_output_leaves_the_product_untouched(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = _product(tmp_path)
    before = {p.name: p.read_bytes() for p in root.iterdir()}
    _run(capsys, "scan", root, "--format", "markdown", "--output", tmp_path / "out.md")
    assert {p.name: p.read_bytes() for p in root.iterdir()} == before


@pytest.mark.parametrize("command", ["scan", "manifest"])
def test_output_reached_through_a_symlinked_ancestor_is_refused_but_the_real_path_works(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], command: str
) -> None:
    """Regression for the macOS CI failure (M6): a temporary directory reached through a link
    (``/var`` -> ``/private/var``) is refused, by design, with nothing created; resolving the path
    first (``Path.resolve()``) makes the identical command succeed. Symlink protection is unchanged."""
    product = tmp_path / "product"
    make_tree(product, {"a.txt": b"hello"})
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    make_symlink(link, real, directory=True)

    def argv(out_dir: Path) -> list[str]:
        out = str(out_dir / "out.json")
        if command == "scan":
            return ["scan", str(product), "--format", "json", "--output", out]
        return ["manifest", "generate", str(product), "--output", out]

    assert main(argv(link)) == EXIT_INPUT
    assert "link" in capsys.readouterr().err
    assert list(real.iterdir()) == []  # nothing was written through the link
    assert main(argv(real.resolve())) == EXIT_OK
    assert (real / "out.json").is_file()
    capsys.readouterr()
    # and the overwrite refusal is only meaningful now that the original exists
    before = (real / "out.json").read_bytes()
    assert main(argv(real.resolve())) == EXIT_INPUT
    assert "already exists" in capsys.readouterr().err
    assert (real / "out.json").read_bytes() == before
