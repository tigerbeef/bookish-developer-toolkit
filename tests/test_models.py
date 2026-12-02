from __future__ import annotations

import pytest

from bookish_qa.models import Entry, EntryKind, Finding, Inventory, ScanResult, Severity


def test_severity_ordering_and_labels() -> None:
    assert Severity.ERROR > Severity.WARNING > Severity.INFO
    assert Severity.WARNING.label == "warning"


@pytest.mark.parametrize(
    ("text", "expected"), [("error", Severity.ERROR), (" Info ", Severity.INFO)]
)
def test_severity_parse(text: str, expected: Severity) -> None:
    assert Severity.parse(text) is expected


def test_severity_parse_rejects_unknown() -> None:
    with pytest.raises(ValueError, match="unknown severity"):
        Severity.parse("fatal")


def test_finding_sort_key_orders_by_severity_then_rule_then_path() -> None:
    a = Finding("BQ010", Severity.ERROR, "m", "z")
    b = Finding("BQ001", Severity.WARNING, "m", "a")
    c = Finding("BQ001", Severity.WARNING, "m", "b")
    d = Finding("BQ002", Severity.INFO, "m", None)
    assert sorted([d, c, b, a], key=Finding.sort_key) == [a, b, c, d]


def _result(*severities: Severity) -> ScanResult:
    inv = Inventory("r", "directory", (Entry("f", EntryKind.FILE, 1),))
    return ScanResult(inv, tuple(Finding("BQ001", s, "m") for s in severities))


@pytest.mark.parametrize(
    ("severities", "fail_on", "expected"),
    [
        ((), Severity.ERROR, False),
        ((Severity.WARNING,), Severity.ERROR, False),
        ((Severity.WARNING,), Severity.WARNING, True),
        ((Severity.INFO,), Severity.INFO, True),
        ((Severity.ERROR,), None, False),
    ],
)
def test_should_fail(
    severities: tuple[Severity, ...], fail_on: Severity | None, expected: bool
) -> None:
    assert _result(*severities).should_fail(fail_on) is expected


def test_counts() -> None:
    result = _result(Severity.ERROR, Severity.ERROR, Severity.INFO)
    assert result.count(Severity.ERROR) == 2
    assert result.count(Severity.WARNING) == 0
    assert result.inventory.count(EntryKind.FILE) == 1
