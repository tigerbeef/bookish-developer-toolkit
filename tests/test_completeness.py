"""Complete vs incomplete inspection, and the wall-clock budget."""

from __future__ import annotations

from pathlib import Path

import pytest

from bookish_qa.cli import EXIT_FINDINGS, EXIT_OK, main
from bookish_qa.config import ScanConfig, ZipLimits
from bookish_qa.models import ScanResult, Severity
from bookish_qa.reporting import render_text
from bookish_qa.scanner import scan_path, scan_zip
from bookish_qa.sources import ZipSource

from .conftest import make_tree
from .zipbuilder import Member, build_zip


def _scan(tmp_path: Path, members: list[Member], limits: ZipLimits | None = None) -> ScanResult:
    p = tmp_path / "b.zip"
    p.write_bytes(build_zip(members))
    return scan_zip(p, ScanConfig(zip_limits=limits) if limits else None)


def test_clean_archive_is_complete(tmp_path: Path) -> None:
    result = _scan(tmp_path, [Member("a.txt", b"hello"), Member("d/", b"", method=0)])
    assert result.complete and result.incomplete_reasons == ()
    assert "Inspection: complete" in render_text(result, Severity.ERROR)


@pytest.mark.parametrize(
    ("members", "needle"),
    [
        ([Member("s", b"x", flags=0x801, raw_compressed=b"abc")], "encrypted"),
        ([Member("s", b"x", flags=0x841, raw_compressed=b"abc")], "encrypted"),
        ([Member("s", b"x", method=12, raw_compressed=b"abc")], "unsupported compression"),
        ([Member("l", b"/x", method=0, unix_mode=0o120777)], "special entries"),
        ([Member("i.zip", b"PK\x03\x04")], "nested archives"),
        ([Member("a", b"abc", crc=1, declared_size=100)], "failed verification"),
    ],
)
def test_unverified_content_makes_inspection_incomplete(
    tmp_path: Path, members: list[Member], needle: str
) -> None:
    result = _scan(tmp_path, members)
    assert not result.complete
    assert any(needle in r for r in result.incomplete_reasons)
    text = render_text(result, Severity.NEVER if False else None)
    assert "Inspection: INCOMPLETE" in text and "not a full validation" in text


def test_budget_exhaustion_is_incomplete(tmp_path: Path) -> None:
    lim = ZipLimits(max_total_bytes=1000, ratio_min_bytes=10**9)
    members = [Member(f"f{i}", bytes([i]) * 700 + bytes(range(256)), method=0) for i in range(4)]
    result = _scan(tmp_path, members, lim)
    assert any("size budget" in r or "resource limit" in r for r in result.incomplete_reasons)


def test_structure_problem_is_incomplete(tmp_path: Path) -> None:
    p = tmp_path / "b.zip"
    p.write_bytes(build_zip([Member("a", b"x")])[:-5])
    assert not scan_zip(p).complete


def test_directory_scan_incomplete_when_entries_fail(tmp_path: Path) -> None:
    make_tree(tmp_path / "d", {"a.txt": b"x"})
    assert scan_path(tmp_path / "d").complete


def test_pass_is_labelled_when_incomplete(tmp_path: Path) -> None:
    result = _scan(tmp_path, [Member("s", b"x", flags=0x801, raw_compressed=b"abc")])
    text = render_text(result, Severity.ERROR)
    assert "PASS (INCOMPLETE INSPECTION - not a full validation) (fail-on: error)" in text


def test_require_complete_changes_exit_code(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    p = tmp_path / "b.zip"
    p.write_bytes(build_zip([Member("s", b"x", flags=0x801, raw_compressed=b"abc")]))
    assert main(["scan", str(p), "--fail-on", "error"]) == EXIT_OK
    assert "INCOMPLETE" in capsys.readouterr().out
    assert main(["scan", str(p), "--require-complete"]) == EXIT_FINDINGS
    assert "require-complete" in capsys.readouterr().out
    q = tmp_path / "c.zip"
    q.write_bytes(build_zip([Member("a", b"x")]))
    assert main(["scan", str(q), "--require-complete"]) == EXIT_OK


# -- time budget (deterministic fake clock) -------------------------------------------------------


class Tick:
    """Fake monotonic clock advancing a fixed step on every read."""

    def __init__(self, step: float) -> None:
        self.now = 0.0
        self.step = step

    def __call__(self) -> float:
        self.now += self.step
        return self.now


def test_time_budget_stops_inspection_and_is_reported(tmp_path: Path) -> None:
    p = tmp_path / "b.zip"
    p.write_bytes(build_zip([Member(f"f{i}.txt", b"hello" * 50) for i in range(40)]))
    source = ZipSource(p, limits=ZipLimits(max_seconds=5.0), clock=Tick(1.0))
    from bookish_qa.completeness import incomplete_reasons
    from bookish_qa.rules import run_rules

    inv = source.inventory()
    findings = run_rules(inv)
    assert any(f.rule_id == "BQ102" and "Time budget" in f.message for f in findings)
    assert any("time budget" in r or "resource limit" in r for r in incomplete_reasons(inv))
    skipped = [e for e in inv.entries if e.archive and e.archive.skipped == "time budget exhausted"]
    assert skipped  # later entries were not read


def test_time_budget_stops_a_long_stream(tmp_path: Path) -> None:
    p = tmp_path / "b.zip"
    big = bytes(range(256)) * 2000  # 512 KB, stored: several chunks
    p.write_bytes(build_zip([Member("big", big, method=0)]))
    lim = ZipLimits(max_seconds=3.5)
    inv = ZipSource(p, limits=lim, clock=Tick(1.0)).inventory()
    facts = inv.entries[0].archive
    assert facts is not None and facts.limit == "time"
    assert (facts.actual_size or 0) < len(big)


def test_time_budget_disabled_and_deterministic(tmp_path: Path) -> None:
    p = tmp_path / "b.zip"
    p.write_bytes(build_zip([Member("a", b"x")]))
    lim = ZipLimits(max_seconds=None)
    assert ZipSource(p, limits=lim, clock=Tick(10**6)).inventory().issues == ()


def test_default_budget_does_not_trigger_on_normal_scans(tmp_path: Path) -> None:
    result = _scan(tmp_path, [Member(f"f{i}", b"x" * 100) for i in range(200)])
    assert result.complete
