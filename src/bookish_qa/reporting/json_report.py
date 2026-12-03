"""Deterministic JSON report.

Byte-for-byte reproducible for the same scan result: sorted keys, two-space indent, ASCII-only
output (every non-ASCII character, bidirectional control and lone surrogate is written as a
``\\uXXXX`` escape), LF newlines, a trailing newline and no timestamps. Strings are untrusted data
(file names come from the scanned product): consumers must not execute or interpret them.
"""

from __future__ import annotations

import json

from bookish_qa.models import ScanResult, Severity
from bookish_qa.reporting.data import build_report


def render_json(
    result: ScanResult, fail_on: Severity | None, *, require_complete: bool = False
) -> str:
    report = build_report(result, fail_on, require_complete=require_complete)
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
