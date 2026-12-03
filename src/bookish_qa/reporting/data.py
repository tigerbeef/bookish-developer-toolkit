"""The report data model: one plain dictionary from which every machine/human report is rendered.

JSON and Markdown are both rendered from :func:`build_report`, so they can never disagree about
counts, order, completeness or the verdict. The dictionary contains only scan-root-relative paths,
the target's basename and fixed tool text; it never contains absolute local paths, the configuration
or manifest file locations, credentials or file contents.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from bookish_qa import __version__
from bookish_qa.models import EntryKind, ScanResult, Severity

REPORT_SCHEMA_ID = "bookish-qa-report"
REPORT_SCHEMA_VERSION = 1
TOOL_NAME = "bookish-qa"


def is_failure(result: ScanResult, fail_on: Severity | None, require_complete: bool) -> bool:
    """The one definition of the gate: findings at/above ``fail_on``, or incomplete if required."""
    return result.should_fail(fail_on) or (require_complete and not result.complete)


def exit_code(result: ScanResult, fail_on: Severity | None, require_complete: bool) -> int:
    """0 when the gate passes, 1 when it fails (2 and 3 are never produced by a finished scan)."""
    return 1 if is_failure(result, fail_on, require_complete) else 0


def build_report(
    result: ScanResult, fail_on: Severity | None, *, require_complete: bool = False
) -> dict[str, Any]:
    """Build the version-1 report dictionary (see ``report-v1.schema.json``)."""
    inv = result.inventory
    findings = sorted(result.findings, key=lambda f: f.sort_key())
    by_severity = Counter(f.severity for f in findings)
    by_rule = Counter(f.rule_id for f in findings)
    manifest: dict[str, Any] | None = None
    if result.manifest is not None:
        m = result.manifest
        manifest = {
            "status": m.status,
            "declared_files": len(m.entries) if m.status == "loaded" else None,
        }
    failed = is_failure(result, fail_on, require_complete)
    return {
        "schema": REPORT_SCHEMA_ID,
        "schema_version": REPORT_SCHEMA_VERSION,
        "tool": {"name": TOOL_NAME, "version": __version__},
        "target": {"name": inv.root_name, "kind": inv.source_kind},
        "inspection": {
            "complete": result.complete,
            "incomplete_reasons": list(result.incomplete_reasons),
        },
        "inventory": {
            "files": inv.count(EntryKind.FILE),
            "directories": inv.count(EntryKind.DIRECTORY),
            "links": inv.count(EntryKind.SYMLINK),
            "other": inv.count(EntryKind.OTHER),
        },
        "manifest": manifest,
        "disabled_rules": sorted(result.disabled_rules),
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.label,
                "path": f.path,
                "message": f.message,
                "hint": f.hint,
            }
            for f in findings
        ],
        "summary": {
            "errors": by_severity[Severity.ERROR],
            "warnings": by_severity[Severity.WARNING],
            "info": by_severity[Severity.INFO],
            "total": len(findings),
            "by_rule": {rule: by_rule[rule] for rule in sorted(by_rule)},
        },
        "result": {
            "fail_on": fail_on.label if fail_on is not None else "never",
            "require_complete": require_complete,
            "passed": not failed,
            "exit_code": 1 if failed else 0,
        },
    }
