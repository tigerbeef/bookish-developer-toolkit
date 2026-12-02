"""Rule registry. Only rules marked *implemented* in docs/rules.md are registered."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass

from bookish_qa.config import ScanConfig
from bookish_qa.models import Finding, Inventory, Severity
from bookish_qa.rules import archive, files


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    title: str
    default_severity: Severity  # BQ004 also emits ERROR for sensitive names
    check: Callable[..., Iterator[Finding]]  # (inventory) or, if ``configured``, (inventory, cfg)
    sources: frozenset[str] = frozenset({"directory", "zip"})  # inventory kinds it applies to
    configured: bool = False


_DIR = frozenset({"directory"})
_ZIP = frozenset({"zip"})

RULES: tuple[Rule, ...] = (
    Rule("BQ001", "Empty file", Severity.WARNING, files.bq001_empty_file),
    Rule("BQ002", "Empty directory", Severity.INFO, files.bq002_empty_directory),
    Rule(
        "BQ003", "Missing required file", Severity.ERROR, files.bq003_missing_required,
        configured=True,
    ),
    Rule("BQ004", "Forbidden or sensitive file", Severity.WARNING, files.bq004_forbidden_files),
    Rule("BQ005", "Duplicate content", Severity.WARNING, files.bq005_duplicates),
    Rule("BQ006", "Unexpected file", Severity.WARNING, files.bq006_unexpected, configured=True),
    Rule("BQ007", "File too large", Severity.WARNING, files.bq007_size, configured=True),
    Rule("BQ008", "Portability", Severity.WARNING, files.bq008_portability),
    Rule("BQ009", "Link or special file", Severity.WARNING, files.bq009_links_and_special, _DIR),
    Rule("BQ010", "Entry could not be inspected", Severity.ERROR, files.bq010_unreadable, _DIR),
    Rule("BQ100", "Unsafe entry path", Severity.ERROR, archive.bq100_unsafe_path, _ZIP),
    Rule("BQ101", "Compression ratio", Severity.ERROR, archive.bq101_compression_ratio, _ZIP),
    Rule("BQ102", "Size or count limit", Severity.ERROR, archive.bq102_limits, _ZIP),
    Rule("BQ103", "Encrypted entry", Severity.WARNING, archive.bq103_encrypted, _ZIP),
    Rule("BQ104", "Integrity failure", Severity.ERROR, archive.bq104_integrity, _ZIP),
    Rule("BQ105", "Duplicate names", Severity.ERROR, archive.bq105_duplicates, _ZIP),
    Rule("BQ106", "Special entry", Severity.ERROR, archive.bq106_special_entries, _ZIP),
    Rule("BQ107", "Nested archive", Severity.WARNING, archive.bq107_nested_archive, _ZIP),
    Rule("BQ108", "Invalid ZIP structure", Severity.ERROR, archive.bq108_invalid_zip, _ZIP),
)  # fmt: skip


def run_rules(inventory: Inventory, cfg: ScanConfig | None = None) -> list[Finding]:
    config = cfg or ScanConfig()
    findings: list[Finding] = []
    for rule in RULES:
        if inventory.source_kind not in rule.sources:
            continue
        found = rule.check(inventory, config) if rule.configured else rule.check(inventory)
        findings.extend(found)
    return sorted(findings, key=Finding.sort_key)
