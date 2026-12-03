"""Human-readable Markdown report, safe to paste into issues, pull requests and wikis.

Every string that can originate from the scanned product (names, paths, finding messages, hints,
reasons) is *untrusted*. It is first made printable with :func:`sanitize` (control characters,
escape sequences, bidirectional overrides and lone surrogates become visible ``\\x..``/``\\u....``
escapes, so a name cannot contain a newline that starts new Markdown structure) and is then placed
inside a Markdown code span whose backtick fence is longer than any backtick run in the text. Inside
a code span no Markdown, HTML, link, image or autolink syntax is interpreted, so a hostile name can
neither inject content nor forge a link. Table cells contain only numbers produced by the tool.
"""

from __future__ import annotations

from typing import Any

from bookish_qa.models import ScanResult, Severity
from bookish_qa.reporting.data import build_report
from bookish_qa.reporting.text import sanitize


def code_span(text: str) -> str:
    """Render untrusted ``text`` as an inert, single-line Markdown code span."""
    safe = sanitize(text)
    if not safe:
        return "*(empty)*"  # an empty code span is not a code span in CommonMark
    longest = run = 0
    for ch in safe:
        run = run + 1 if ch == "`" else 0
        longest = max(longest, run)
    fence = "`" * (longest + 1)
    # CommonMark strips one space from each side when both are present, and a backtick at an edge
    # would merge with the fence: pad in exactly those cases so the text survives intact.
    edge_tick = safe.startswith("`") or safe.endswith("`")
    stripped_spaces = safe.startswith(" ") and safe.endswith(" ") and safe.strip(" ")
    if edge_tick or stripped_spaces:
        return f"{fence} {safe} {fence}"
    return f"{fence}{safe}{fence}"


def _plural(n: int, singular: str, plural: str | None = None) -> str:
    return f"{n} {singular if n == 1 else (plural or singular + 's')}"


def render_markdown_from_report(report: dict[str, Any]) -> str:
    inv = report["inventory"]
    summary = report["summary"]
    inspection = report["inspection"]
    result = report["result"]
    gate = f"fail-on `{result['fail_on']}`"
    if result["require_complete"]:
        gate += ", require-complete"
    lines = [
        "# Bookish QA report",
        "",
        f"- **Result:** {'PASS' if result['passed'] else 'FAIL'} ({gate})",
        f"- **Target:** {code_span(report['target']['name'])} ({report['target']['kind']})",
        f"- **Tool:** {report['tool']['name']} {report['tool']['version']}, "
        f"report schema {report['schema']} v{report['schema_version']}",
        "- **Inspection:** "
        + (
            "complete"
            if inspection["complete"]
            else "**INCOMPLETE** - not everything could be verified"
        ),
    ]
    if not inspection["complete"]:
        lines += [f"  - {code_span(reason)}" for reason in inspection["incomplete_reasons"]]
        if result["passed"]:
            lines += [
                "",
                "> **Incomplete inspection:** a passing result here is not a full validation of "
                "the product.",
            ]
    lines += [
        "",
        "## Summary",
        "",
        "| Errors | Warnings | Info | Total |",
        "|---:|---:|---:|---:|",
        f"| {summary['errors']} | {summary['warnings']} | {summary['info']} | {summary['total']} |",
        "",
        "Inspected: "
        + ", ".join(
            (
                _plural(inv["files"], "file"),
                _plural(inv["directories"], "directory", "directories"),
                _plural(inv["links"], "link"),
                f"{inv['other']} other",
            )
        )
        + ".",
    ]
    manifest = report["manifest"]
    if manifest is not None:
        detail = (
            _plural(manifest["declared_files"], "file") + " declared"
            if manifest["status"] == "loaded"
            else manifest["status"].upper()
        )
        lines += ["", f"Manifest: {manifest['status']} ({detail})."]
    if report["disabled_rules"]:
        lines += ["", "Rules disabled by configuration: " + ", ".join(report["disabled_rules"])]
    lines += ["", "## Findings", ""]
    findings = report["findings"]
    if not findings:
        lines.append("No findings.")
    for severity in (Severity.ERROR, Severity.WARNING, Severity.INFO):
        group = [f for f in findings if f["severity"] == severity.label]
        if not group:
            continue
        lines += [f"### {severity.label.capitalize()} ({len(group)})", ""]
        for f in group:
            where = code_span(f["path"]) if f["path"] is not None else "(scan)"
            lines.append(f"- **{f['rule_id']}** {where}")
            lines.append(f"  - {code_span(f['message'])}")
            if f["hint"]:
                lines.append(f"  - Hint: {code_span(f['hint'])}")
        lines.append("")
    while lines and lines[-1] == "":
        lines.pop()
    return "\n".join(lines) + "\n"


def render_markdown(
    result: ScanResult, fail_on: Severity | None, *, require_complete: bool = False
) -> str:
    return render_markdown_from_report(
        build_report(result, fail_on, require_complete=require_complete)
    )
