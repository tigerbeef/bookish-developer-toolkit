"""Core data models. All paths are scan-root-relative and use ``/`` separators."""

from __future__ import annotations

import enum
from dataclasses import dataclass


class Severity(enum.IntEnum):
    """Finding severity; ordering is meaningful (``ERROR`` > ``WARNING`` > ``INFO``)."""

    INFO = 10
    WARNING = 20
    ERROR = 30

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, text: str) -> Severity:
        try:
            return cls[text.strip().upper()]
        except KeyError:
            raise ValueError(f"unknown severity: {text!r}") from None


class EntryKind(enum.Enum):
    FILE = "file"
    DIRECTORY = "directory"
    SYMLINK = "symlink"  # symbolic links, Windows junctions and other name-surrogate reparse points
    OTHER = "other"  # devices, sockets, FIFOs, or entries that vanished before classification


@dataclass(frozen=True, slots=True)
class Entry:
    """One filesystem object. ``error`` is set when it could not be inspected reliably."""

    path: str
    kind: EntryKind
    size: int | None = None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    path: str | None = None
    hint: str | None = None

    def sort_key(self) -> tuple[int, str, str, str]:
        return (-int(self.severity), self.rule_id, self.path or "", self.message)


@dataclass(frozen=True, slots=True)
class Inventory:
    """Everything a scan observed. ``root_name`` is a basename only, never an absolute path."""

    root_name: str
    source_kind: str
    entries: tuple[Entry, ...]

    def count(self, kind: EntryKind) -> int:
        return sum(1 for e in self.entries if e.kind is kind)


@dataclass(frozen=True, slots=True)
class ScanResult:
    inventory: Inventory
    findings: tuple[Finding, ...]

    def count(self, severity: Severity) -> int:
        return sum(1 for f in self.findings if f.severity is severity)

    def should_fail(self, fail_on: Severity | None) -> bool:
        """True when any finding is at or above ``fail_on`` (``None`` means never fail)."""
        return fail_on is not None and any(f.severity >= fail_on for f in self.findings)
