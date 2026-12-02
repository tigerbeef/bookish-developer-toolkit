"""End-to-end scans of real directories: correctness, read-only guarantee and privacy."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from bookish_qa.config import ScanConfig
from bookish_qa.errors import LimitError
from bookish_qa.models import Severity
from bookish_qa.reporting import render_text
from bookish_qa.scanner import scan_directory

from .conftest import make_symlink, make_tree, read_only_guard, snapshot

SECRET_MARKER = b"SUPER-SECRET-CONTENT-MARKER-7f3a"


def _bundle(root: Path) -> None:
    make_tree(
        root,
        {
            "README.md": b"# Product\n",
            "content/chapter1.txt": b"hello",
            "content/empty.txt": b"",
            "content/.DS_Store": b"junk",
            "assets/": None,
            ".env": SECRET_MARKER,
            ".env.example": b"KEY=",
            ".git/config": b"[core]",
            "__MACOSX/._chapter": b"x",
        },
    )


def test_realistic_bundle_findings(tmp_path: Path) -> None:
    _bundle(tmp_path)
    result = scan_directory(tmp_path)
    got = [(f.severity.label, f.rule_id, f.path) for f in result.findings]
    assert got == [
        ("error", "BQ004", ".env"),
        ("warning", "BQ001", "content/empty.txt"),
        ("warning", "BQ004", ".git"),
        ("warning", "BQ004", "__MACOSX"),
        ("warning", "BQ004", "content/.DS_Store"),
        ("info", "BQ002", "assets"),
    ]
    assert result.should_fail(Severity.ERROR)


def test_clean_bundle_has_no_findings(tmp_path: Path) -> None:
    make_tree(tmp_path, {"book.epub": b"x", "docs/guide.pdf": b"y"})
    result = scan_directory(tmp_path)
    assert result.findings == ()
    assert not result.should_fail(Severity.INFO)


def test_scan_does_not_modify_target(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _bundle(root)
    make_tree(root, {"nested/a/b/c.txt": b"deep"})
    before = snapshot(root)
    scan_directory(root)
    scan_directory(root)
    assert snapshot(root) == before


def test_scan_passes_the_strict_read_only_guard(tmp_path: Path) -> None:
    root = tmp_path / "target"
    _bundle(root)
    make_tree(root, {"b/c.txt": b"x"})
    with read_only_guard():
        result = scan_directory(root)
    assert result.findings


def test_scan_does_not_modify_target_with_links(tmp_path: Path) -> None:
    root, outside = tmp_path / "root", tmp_path / "outside"
    make_tree(root, {"f.txt": b"x"})
    make_tree(outside, {"o.txt": b"outside"})
    make_symlink(root / "esc", outside, directory=True)
    before_root, before_outside = snapshot(root), snapshot(outside)
    with read_only_guard():
        result = scan_directory(root)
    assert snapshot(root) == before_root
    assert snapshot(outside) == before_outside
    assert [f.rule_id for f in result.findings] == ["BQ009"]


def test_report_has_no_absolute_paths_or_contents(tmp_path: Path) -> None:
    root = tmp_path / "my-bundle"
    _bundle(root)
    out = render_text(scan_directory(root), Severity.ERROR)
    assert str(tmp_path) not in out
    assert str(root) not in out
    assert tmp_path.name not in out  # parent directory names never appear
    assert tmp_path.drive == "" or tmp_path.drive not in out
    assert "SUPER-SECRET" not in out
    assert "Target: my-bundle (directory)" in out


def test_findings_never_contain_file_contents(tmp_path: Path) -> None:
    _bundle(tmp_path)
    for f in scan_directory(tmp_path).findings:
        blob = f"{f.message} {f.path} {f.hint}"
        assert SECRET_MARKER.decode() not in blob


def test_scan_is_deterministic(tmp_path: Path) -> None:
    _bundle(tmp_path)
    first = render_text(scan_directory(tmp_path), Severity.ERROR)
    second = render_text(scan_directory(tmp_path), Severity.ERROR)
    assert first == second


def test_limits_propagate(tmp_path: Path) -> None:
    make_tree(tmp_path, {f"{i}.txt": b"x" for i in range(3)})
    with pytest.raises(LimitError):
        scan_directory(tmp_path, ScanConfig(max_entries=2))


@pytest.mark.skipif(
    sys.platform == "win32", reason="control characters are invalid in Windows names"
)
def test_hostile_names_cannot_inject_terminal_sequences(tmp_path: Path) -> None:
    (tmp_path / "x\x1b]0;owned\x07.pyc").write_bytes(b"x")
    out = render_text(scan_directory(tmp_path), Severity.ERROR)
    assert "\x1b" not in out
    assert "\x07" not in out
    assert "\\x1b]0;owned\\x07.pyc" in out
