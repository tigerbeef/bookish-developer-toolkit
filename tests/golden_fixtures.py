"""Fixed scan results used for the golden report files (no filesystem, fully deterministic)."""

from __future__ import annotations

from bookish_qa.models import (
    Entry,
    EntryKind,
    Finding,
    Inventory,
    ManifestEntry,
    ManifestState,
    ScanResult,
    Severity,
)


def clean_result() -> ScanResult:
    entries = (Entry("README.md", EntryKind.FILE, 10), Entry("docs", EntryKind.DIRECTORY))
    return ScanResult(Inventory("product", "directory", entries), ())


def mixed_result() -> ScanResult:
    """Errors, warnings and info, a scan-level finding, a hostile name, an incomplete inspection,
    a loaded manifest and a disabled rule. Findings are deliberately given out of order."""
    entries = (
        Entry("a.txt", EntryKind.FILE, 3),
        Entry("b|c`d.txt", EntryKind.FILE, 0),
        Entry("docs", EntryKind.DIRECTORY),
        Entry("link", EntryKind.SYMLINK),
    )
    findings = (
        Finding("BQ002", Severity.INFO, "Empty directory.", "docs", "Remove it."),
        Finding("BQ204", Severity.ERROR, "SHA-256 differs from the manifest.", "a.txt", None),
        Finding("BQ001", Severity.WARNING, "Empty file (0 bytes).", "b|c`d.txt", "Add content."),
        Finding(
            "BQ004",
            Severity.ERROR,
            "Sensitive file name '.env\x1b[31m' (contents were not read).\n# Injected",
            "x/.env\x1b[31m\n# Injected‮",
            "Remove it from the release.",
        ),
        Finding("BQ201", Severity.ERROR, "Scan-level problem.", None, None),
    )
    manifest = ManifestState("loaded", entries=(ManifestEntry("a.txt", 3, "0" * 64),))
    return ScanResult(
        Inventory("product", "directory", entries),
        findings,
        incomplete_reasons=("2 files could not be hashed, so hash-based checks are partial",),
        disabled_rules=("BQ008", "BQ005"),
        manifest=manifest,
    )
