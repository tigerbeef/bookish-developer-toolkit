from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from bookish_qa import __version__
from bookish_qa.models import Entry, EntryKind, Finding, Inventory, ScanResult, Severity
from bookish_qa.reporting import render_text, sanitize


def _result(findings: tuple[Finding, ...] = (), root: str = "bundle") -> ScanResult:
    entries = (Entry("a.txt", EntryKind.FILE, 1), Entry("d", EntryKind.DIRECTORY))
    return ScanResult(Inventory(root, "directory", entries), findings)


def test_sanitize_escapes_control_and_bidi_characters() -> None:
    assert sanitize("a\x1b[31mb") == "a\\x1b[31mb"
    assert sanitize("x\ny\t") == "x\\x0ay\\x09"
    assert sanitize("a‮b") == "a\\u202eb"  # right-to-left override
    assert sanitize("\ud800") == "\\ud800"  # lone surrogate (undecodable filename bytes)
    assert sanitize("\U000e0001") == "\\U000e0001"  # tag character


def test_sanitize_keeps_printable_unicode() -> None:
    assert sanitize("café ünï 日本語 🙂") == "café ünï 日本語 🙂"


@given(st.text())
def test_sanitize_output_is_always_printable(text: str) -> None:
    assert sanitize(text).isprintable()


@given(st.text(alphabet=st.characters(codec="utf-8", categories=("L", "N", "P", "S")), max_size=50))
def test_sanitize_is_identity_on_printable_text(text: str) -> None:
    assert sanitize(text) == text


def test_render_no_findings() -> None:
    out = render_text(_result(), Severity.ERROR)
    assert out == (
        f"Bookish QA {__version__}\n"
        "Target: bundle (directory)\n"
        "Inspected: 1 file, 1 directory, 0 links, 0 other\n"
        "Inspection: complete\n"
        "\n"
        "No findings.\n"
        "\n"
        "Summary: 0 errors, 0 warnings, 0 info. Result: PASS (fail-on: error)\n"
    )


def test_render_findings_and_verdict() -> None:
    findings = (
        Finding("BQ004", Severity.ERROR, "Bad.", "x/.env", "Remove it."),
        Finding("BQ001", Severity.WARNING, "Empty.", "a.txt"),
        Finding("BQ010", Severity.INFO, "Scan-level.", None),
    )
    out = render_text(_result(findings), Severity.WARNING)
    assert "ERROR    BQ004  x/.env\n         Bad.\n         Hint: Remove it.\n" in out
    assert "WARNING  BQ001  a.txt\n         Empty.\n" in out
    assert "INFO     BQ010  (scan)\n" in out
    assert out.endswith("Summary: 1 error, 1 warning, 1 info. Result: FAIL (fail-on: warning)\n")


def test_render_never_gate() -> None:
    out = render_text(_result((Finding("BQ004", Severity.ERROR, "m", "p"),)), None)
    assert "Result: PASS (fail-on: never)" in out


def test_render_sanitises_paths_messages_hints_and_root() -> None:
    finding = Finding("BQ001", Severity.WARNING, "m\x1b[2J", "p\n‮", "h\x07")
    out = render_text(_result((finding,), root="r\x1b]0;pwn\x07"), Severity.ERROR)
    assert "\x1b" not in out
    assert "‮" not in out
    assert "\x07" not in out
    assert "r\\x1b]0;pwn\\x07" in out


@pytest.mark.parametrize("count", [0, 1, 2])
def test_plural_forms(count: int) -> None:
    findings = tuple(Finding("BQ001", Severity.ERROR, "m", f"p{i}") for i in range(count))
    out = render_text(_result(findings), Severity.ERROR)
    assert f"{count} error{'' if count == 1 else 's'}," in out
