"""M5 report tests: JSON/Markdown renderers, schema, golden files, determinism, injection safety."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from bookish_qa import __version__
from bookish_qa.models import (
    Entry,
    EntryKind,
    Finding,
    Inventory,
    ManifestState,
    ScanResult,
    Severity,
)
from bookish_qa.reporting import (
    REPORT_SCHEMA_ID,
    REPORT_SCHEMA_VERSION,
    build_report,
    exit_code,
    is_failure,
    render_json,
    render_markdown,
    sanitize,
)
from bookish_qa.reporting.markdown import code_span
from bookish_qa.reporting.schema import report_schema_text

from .golden_fixtures import clean_result, mixed_result
from .schema_check import validate

GOLDEN = Path(__file__).parent / "golden"
SCHEMA = json.loads(report_schema_text())


def _golden(name: str) -> str:
    return (GOLDEN / name).read_bytes().decode("utf-8").replace("{{VERSION}}", __version__)


# --- golden files ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "result", "fail_on", "rc"),
    [
        ("clean", clean_result(), Severity.ERROR, False),
        ("mixed", mixed_result(), Severity.WARNING, True),
    ],
)
def test_golden_reports(name: str, result: ScanResult, fail_on: Severity, rc: bool) -> None:
    assert render_json(result, fail_on, require_complete=rc) == _golden(f"{name}.json")
    assert render_markdown(result, fail_on, require_complete=rc) == _golden(f"{name}.md")


def test_golden_files_are_lf_only_and_ascii_json() -> None:
    for path in GOLDEN.iterdir():
        raw = path.read_bytes()
        assert b"\r" not in raw, path.name
        if path.suffix == ".json":
            raw.decode("ascii")


# --- schema -----------------------------------------------------------------------------------


def test_schema_text_is_valid_json_and_matches_constants() -> None:
    assert SCHEMA["properties"]["schema"]["const"] == REPORT_SCHEMA_ID
    assert SCHEMA["properties"]["schema_version"]["const"] == REPORT_SCHEMA_VERSION


@pytest.mark.parametrize("result", [clean_result(), mixed_result()])
def test_rendered_json_conforms_to_the_schema(result: ScanResult) -> None:
    assert validate(json.loads(render_json(result, Severity.ERROR)), SCHEMA) == []


def _mutations() -> list[tuple[str, Any]]:
    def drop(report: dict[str, Any]) -> None:
        del report["summary"]

    def extra(report: dict[str, Any]) -> None:
        report["unexpected"] = 1

    def bad_severity(report: dict[str, Any]) -> None:
        report["findings"][0]["severity"] = "fatal"

    def negative(report: dict[str, Any]) -> None:
        report["inventory"]["files"] = -1

    def bad_rule(report: dict[str, Any]) -> None:
        report["findings"][0]["rule_id"] = "X1"

    def version(report: dict[str, Any]) -> None:
        report["schema_version"] = 2

    def exit_two(report: dict[str, Any]) -> None:
        report["result"]["exit_code"] = 2

    def bool_as_int(report: dict[str, Any]) -> None:
        report["inventory"]["files"] = True

    def by_rule_zero(report: dict[str, Any]) -> None:
        report["summary"]["by_rule"]["BQ001"] = 0

    def manifest_shape(report: dict[str, Any]) -> None:
        report["manifest"] = {"status": "loaded"}

    return [
        (f.__name__, f)
        for f in (
            drop, extra, bad_severity, negative, bad_rule, version, exit_two, bool_as_int,
            by_rule_zero, manifest_shape,
        )
    ]  # fmt: skip


@pytest.mark.parametrize(("name", "mutate"), _mutations(), ids=[m[0] for m in _mutations()])
def test_schema_validator_rejects_broken_reports(name: str, mutate: Any) -> None:
    report = json.loads(render_json(mixed_result(), Severity.ERROR))
    mutate(report)
    assert validate(report, SCHEMA), name


# --- content, ordering, counts ----------------------------------------------------------------


def test_findings_are_ordered_by_severity_rule_path_message() -> None:
    report = build_report(mixed_result(), Severity.ERROR)
    order = [(f["severity"], f["rule_id"]) for f in report["findings"]]
    assert order == [
        ("error", "BQ004"),
        ("error", "BQ201"),
        ("error", "BQ204"),
        ("warning", "BQ001"),
        ("info", "BQ002"),
    ]


def test_summary_counts_are_exact() -> None:
    report = build_report(mixed_result(), Severity.ERROR)
    assert report["summary"] == {
        "errors": 3,
        "warnings": 1,
        "info": 1,
        "total": 5,
        "by_rule": {"BQ001": 1, "BQ002": 1, "BQ004": 1, "BQ201": 1, "BQ204": 1},
    }
    assert report["disabled_rules"] == ["BQ005", "BQ008"]  # sorted
    assert report["inventory"] == {"files": 2, "directories": 1, "links": 1, "other": 0}


def test_inspection_status_is_explicit() -> None:
    assert build_report(clean_result(), Severity.ERROR)["inspection"] == {
        "complete": True,
        "incomplete_reasons": [],
    }
    inspection = build_report(mixed_result(), Severity.ERROR)["inspection"]
    assert inspection["complete"] is False
    assert inspection["incomplete_reasons"]


@pytest.mark.parametrize("fail_on", [Severity.ERROR, Severity.WARNING, Severity.INFO, None])
@pytest.mark.parametrize("rc", [False, True])
@pytest.mark.parametrize("result", [clean_result(), mixed_result()])
def test_report_verdict_matches_the_exit_code_contract(
    result: ScanResult, fail_on: Severity | None, rc: bool
) -> None:
    report = build_report(result, fail_on, require_complete=rc)
    expected = result.should_fail(fail_on) or (rc and not result.complete)
    assert is_failure(result, fail_on, rc) is expected
    assert report["result"] == {
        "fail_on": fail_on.label if fail_on else "never",
        "require_complete": rc,
        "passed": not expected,
        "exit_code": exit_code(result, fail_on, rc),
    }
    assert exit_code(result, fail_on, rc) == (1 if expected else 0)


def test_incomplete_but_passing_is_labelled_in_markdown() -> None:
    result = ScanResult(
        Inventory("p", "zip", (Entry("a", EntryKind.FILE, 1),)),
        (),
        incomplete_reasons=("1 encrypted entries (content not verified)",),
    )
    out = render_markdown(result, Severity.ERROR)
    assert "**Result:** PASS" in out
    assert "**INCOMPLETE**" in out
    assert "not a full validation" in out
    assert json.loads(render_json(result, Severity.ERROR))["inspection"]["complete"] is False


def test_manifest_states_in_report() -> None:
    inv = Inventory("p", "directory", ())
    for state, declared in (("missing", None), ("invalid", None)):
        res = ScanResult(inv, (), manifest=ManifestState(state))
        assert build_report(res, None)["manifest"] == {"status": state, "declared_files": declared}
    assert build_report(ScanResult(inv, ()), None)["manifest"] is None


def test_json_is_deterministic_and_has_no_timestamp() -> None:
    first = render_json(mixed_result(), Severity.ERROR)
    assert first == render_json(mixed_result(), Severity.ERROR)
    assert first.endswith("}\n")
    assert not re.search(r"20\d\d-\d\d-\d\d|\d\d:\d\d:\d\d", first)
    keys = json.loads(first)
    assert list(keys) == sorted(keys)


def test_input_order_does_not_change_the_report() -> None:
    result = mixed_result()
    reversed_result = ScanResult(
        result.inventory,
        tuple(reversed(result.findings)),
        result.incomplete_reasons,
        result.disabled_rules,
        result.manifest,
    )
    assert render_json(result, Severity.ERROR) == render_json(reversed_result, Severity.ERROR)
    assert render_markdown(result, Severity.ERROR) == render_markdown(
        reversed_result, Severity.ERROR
    )


# --- injection safety -------------------------------------------------------------------------

_CODE_FENCE = re.compile(r"(`+)")


def parse_code_span(text: str) -> str:
    """Parse one CommonMark code span at the start of ``text`` (spec 6.1) and return its content."""
    opening = _CODE_FENCE.match(text)
    assert opening is not None
    fence = opening.group(1)
    pos = len(fence)
    while True:
        run = _CODE_FENCE.search(text, pos)
        assert run is not None, "unterminated code span"
        if run.group(1) == fence:
            content = text[len(fence) : run.start()]
            break
        pos = run.end()
    if content.startswith(" ") and content.endswith(" ") and content.strip(" "):
        content = content[1:-1]
    return content


def test_empty_text_renders_a_placeholder() -> None:
    assert code_span("") == "*(empty)*"


@given(st.text(min_size=1, max_size=80))
def test_code_span_round_trips_any_text(text: str) -> None:
    span = code_span(text)
    assert "\n" not in span and "\r" not in span
    assert parse_code_span(span) == sanitize(text)
    # Nothing follows the span: it is the whole string.
    fence = _CODE_FENCE.match(span)
    assert fence is not None
    assert span.endswith(fence.group(1))


@pytest.mark.parametrize(
    "hostile",
    [
        "evil\n# Injected heading",
        "x\n- [click](javascript:alert(1))",
        "<script>alert(1)</script>",
        "![img](http://example.invalid/t.png)",
        "http://example.invalid/auto",
        "a|b|c",
        "`` ` ``",
        "```\n```html\n<b>x",
        "\u202egnp.exe",
        "\x1b]0;title\x07\x1b[2J",
        "tail\\",
        "\ud800lone",
    ],
)
def test_hostile_names_cannot_add_markdown_structure(hostile: str) -> None:
    finding = Finding("BQ004", Severity.ERROR, f"bad {hostile}", hostile, f"hint {hostile}")
    inv = Inventory(hostile, "directory", (Entry("a", EntryKind.FILE, 1),))
    out = render_markdown(ScanResult(inv, (finding,), (hostile,)), Severity.ERROR)
    allowed = (
        "# Bookish",
        "- **",
        "  - ",
        "## ",
        "### ",
        "| ",
        "|---",
        "> ",
        "Inspected",
        "Manifest",
    )
    for line in out.split("\n"):
        assert not line or line.startswith(allowed), line
    assert out.count("\n# ") == 0 and not out.startswith("# Injected")
    assert "\r" not in out and "\x1b" not in out and "\u202e" not in out
    # The hostile text only ever appears inside code spans: stripping every span leaves no payload.
    stripped = re.sub(r"(`+).*?\1", "", out)
    for marker in ("<script", "javascript:", "http://", "![", "Injected"):
        assert marker not in stripped
    out.encode("utf-8")  # always encodable (lone surrogates are escaped)


@given(
    st.text(max_size=40),
    st.text(max_size=40),
    st.text(max_size=40),
    st.sampled_from(list(Severity)),
)
@settings(max_examples=150)
def test_any_text_gives_valid_ascii_json_and_safe_markdown(
    path: str, message: str, hint: str, severity: Severity
) -> None:
    finding = Finding("BQ001", severity, message, path or None, hint or None)
    res = ScanResult(Inventory(path, "zip", ()), (finding,), (message,))
    text = render_json(res, Severity.ERROR)
    text.encode("ascii")
    parsed = json.loads(text)
    assert validate(parsed, SCHEMA) == []
    assert parsed["findings"][0]["message"] == message
    md = render_markdown(res, Severity.ERROR)
    assert "\r" not in md and "\x1b" not in md
    md.encode("utf-8")


def test_reports_contain_no_absolute_paths_or_content_fields() -> None:
    blob = render_json(mixed_result(), Severity.ERROR) + render_markdown(
        mixed_result(), Severity.ERROR
    )
    assert not re.search(r"[A-Za-z]:\\\\|(?<![\w.])/(home|Users|tmp|var)/", blob)
