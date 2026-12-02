"""Rule registry. Only rules marked *implemented* in docs/rules.md are registered."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass

from bookish_qa.models import Finding, Inventory, Severity
from bookish_qa.rules import files


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    title: str
    default_severity: Severity  # BQ004 also emits ERROR for sensitive names
    check: Callable[[Inventory], Iterator[Finding]]


RULES: tuple[Rule, ...] = (
    Rule("BQ001", "Empty file", Severity.WARNING, files.bq001_empty_file),
    Rule("BQ002", "Empty directory", Severity.INFO, files.bq002_empty_directory),
    Rule("BQ004", "Forbidden or sensitive file", Severity.WARNING, files.bq004_forbidden_files),
    Rule("BQ009", "Link or special file", Severity.WARNING, files.bq009_links_and_special),
    Rule("BQ010", "Entry could not be inspected", Severity.ERROR, files.bq010_unreadable),
)  # fmt: skip


def run_rules(inventory: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    for rule in RULES:
        findings.extend(rule.check(inventory))
    return sorted(findings, key=Finding.sort_key)
