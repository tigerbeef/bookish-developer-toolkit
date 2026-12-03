"""Rule registry. Only rules marked *implemented* in docs/rules.md are registered."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace

from bookish_qa.config import ScanConfig
from bookish_qa.models import Finding, Inventory, ManifestState, Severity
from bookish_qa.rules import archive, files, manifest


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    title: str
    default_severity: Severity  # BQ004 also emits ERROR for sensitive names
    check: Callable[..., Iterator[Finding]]  # (inventory) or, if ``configured``, (inventory, cfg)
    sources: frozenset[str] = frozenset({"directory", "zip"})  # inventory kinds it applies to
    configured: bool = False
    needs_manifest: bool = False  # check(inventory, manifest_state); runs only with a manifest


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
    Rule("BQ200", "Manifest missing", Severity.ERROR, manifest.bq200_missing, needs_manifest=True),
    Rule("BQ201", "Manifest invalid", Severity.ERROR, manifest.bq201_invalid, needs_manifest=True),
    Rule("BQ202", "Declared file missing", Severity.ERROR, manifest.bq202_declared_missing,
         needs_manifest=True),
    Rule("BQ203", "Undeclared file", Severity.WARNING, manifest.bq203_undeclared,
         needs_manifest=True),
    Rule("BQ204", "Hash mismatch", Severity.ERROR, manifest.bq204_hash_mismatch,
         needs_manifest=True),
    Rule("BQ205", "Size mismatch", Severity.ERROR, manifest.bq205_size_mismatch,
         needs_manifest=True),
    Rule("BQ206", "Unsafe, duplicate or self-referencing manifest path", Severity.ERROR,
         manifest.bq206_unsafe_paths, needs_manifest=True),
)  # fmt: skip


def disabled_rules(cfg: ScanConfig) -> tuple[str, ...]:
    """Rule ids configuration has switched off (reports always say so)."""
    return tuple(rule_id for rule_id, level in cfg.severities if level == "off")


def run_rules(
    inventory: Inventory, cfg: ScanConfig | None = None, manifest: ManifestState | None = None
) -> list[Finding]:
    config = cfg or ScanConfig()
    levels = dict(config.severities)
    findings: list[Finding] = []
    for rule in RULES:
        if inventory.source_kind not in rule.sources:
            continue
        if rule.needs_manifest:
            if manifest is None:
                continue
            found = rule.check(inventory, manifest)
        elif rule.configured:
            found = rule.check(inventory, config)
        else:
            found = rule.check(inventory)
        level = levels.get(rule.rule_id)
        if level == "off":
            continue
        if level is None:
            findings.extend(found)
        else:
            severity = Severity.parse(level)
            findings.extend(replace(f, severity=severity) for f in found)
    return sorted(findings, key=Finding.sort_key)
