"""Plain-text report. Deterministic; contains only scan-root-relative paths and the root basename.

File names are attacker-controlled, so every dynamic string is sanitised: control characters,
ANSI escape introducers, bidirectional overrides and lone surrogates are rendered as escapes.
"""

from __future__ import annotations

from bookish_qa import __version__
from bookish_qa.models import EntryKind, ScanResult, Severity
from bookish_qa.reporting.data import is_failure


def sanitize(text: str) -> str:
    """Replace non-printable characters with visible escapes (prevents terminal injection)."""
    out: list[str] = []
    for ch in text:
        if ch.isprintable():
            out.append(ch)
            continue
        code = ord(ch)
        if code < 0x100:
            out.append(f"\\x{code:02x}")
        elif code < 0x10000:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    return "".join(out)


def _plural(n: int, singular: str, plural: str | None = None) -> str:
    return f"{n} {singular if n == 1 else (plural or singular + 's')}"


def render_text(
    result: ScanResult, fail_on: Severity | None, *, require_complete: bool = False
) -> str:
    inv = result.inventory
    lines = [
        f"Bookish QA {__version__}",
        f"Target: {sanitize(inv.root_name)} ({inv.source_kind})",
        "Inspected: "
        + ", ".join(
            (
                _plural(inv.count(EntryKind.FILE), "file"),
                _plural(inv.count(EntryKind.DIRECTORY), "directory", "directories"),
                _plural(inv.count(EntryKind.SYMLINK), "link"),
                f"{inv.count(EntryKind.OTHER)} other",
            )
        ),
    ]
    if result.complete:
        lines.append("Inspection: complete")
    else:
        lines.append("Inspection: INCOMPLETE - not everything could be verified:")
        lines.extend(f"  - {sanitize(reason)}" for reason in result.incomplete_reasons)
    if result.manifest is not None:
        m = result.manifest
        detail = f"{len(m.entries)} files declared" if m.status == "loaded" else m.status.upper()
        lines.append(f"Manifest: {m.status} ({detail})")
    if result.disabled_rules:
        lines.append("Rules disabled by configuration: " + ", ".join(result.disabled_rules))
    lines.append("")
    if not result.findings:
        lines.append("No findings.")
    for f in result.findings:
        where = sanitize(f.path) if f.path is not None else "(scan)"
        lines.append(f"{f.severity.label.upper():<8} {f.rule_id}  {where}")
        lines.append(f"         {sanitize(f.message)}")
        if f.hint:
            lines.append(f"         Hint: {sanitize(f.hint)}")
    failed = is_failure(result, fail_on, require_complete)
    verdict = "FAIL" if failed else "PASS"
    gate = f"fail-on: {fail_on.label}" if fail_on is not None else "fail-on: never"
    if require_complete:
        gate += ", require-complete"
    if not result.complete:
        verdict += " (INCOMPLETE INSPECTION - not a full validation)" if verdict == "PASS" else ""
    lines += [
        "",
        "Summary: "
        + ", ".join(
            (
                _plural(result.count(Severity.ERROR), "error"),
                _plural(result.count(Severity.WARNING), "warning"),
                f"{result.count(Severity.INFO)} info",
            )
        )
        + f". Result: {verdict} ({gate})",
    ]
    return "\n".join(lines) + "\n"
