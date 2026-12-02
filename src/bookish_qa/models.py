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
class ArchiveFacts:
    """Facts observed about one ZIP entry. Rules judge them; the source never extracts anything."""

    method: int
    compressed_size: int
    declared_size: int
    actual_size: int | None = None  # bytes produced by streaming (None if not decompressed)
    encrypted: bool = False
    crc_ok: bool | None = None  # None: not verified
    unsafe: tuple[str, ...] = ()  # reasons the stored name is unsafe to extract
    special: str | None = None  # symlink / device / fifo / socket
    nested: str | None = None  # detected nested archive type
    ratio_exceeded: bool = False
    size_mismatch: bool = False
    corrupt: bool = False  # compressed stream invalid, truncated or ends inconsistently
    limit: str | None = None  # streamed/declared size limit that stopped inspection
    skipped: str | None = None  # why content was not inspected


@dataclass(frozen=True, slots=True)
class Entry:
    """One filesystem object. ``error`` is set when it could not be inspected reliably."""

    path: str
    kind: EntryKind
    size: int | None = None
    error: str | None = None
    archive: ArchiveFacts | None = None
    sha256: str | None = None  # hex digest, only when the whole content was streamed and verified
    unhashed: str | None = None  # why a hash candidate could not be hashed (never silent)


@dataclass(frozen=True, slots=True)
class ArchiveIssue:
    """An archive-level problem. ``code``: invalid | limit | ratio | unsupported."""

    code: str
    message: str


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
    issues: tuple[ArchiveIssue, ...] = ()

    def count(self, kind: EntryKind) -> int:
        return sum(1 for e in self.entries if e.kind is kind)


@dataclass(frozen=True, slots=True)
class ManifestEntry:
    path: str
    size: int
    sha256: str


@dataclass(frozen=True, slots=True)
class ManifestProblem:
    """``code`` is ``BQ201`` (invalid manifest) or ``BQ206`` (unsafe, duplicate or self path)."""

    code: str
    message: str
    path: str | None = None


@dataclass(frozen=True, slots=True)
class ManifestState:
    """What was learned from the manifest. ``status``: ``missing`` | ``invalid`` | ``loaded``.

    ``entries`` holds only declarations that passed every path and schema check; it is empty unless
    the status is ``loaded``. ``self_path`` is the manifest's own scan-root-relative path when it
    lives inside the scanned directory.
    """

    status: str
    reason: str = ""
    entries: tuple[ManifestEntry, ...] = ()
    problems: tuple[ManifestProblem, ...] = ()
    self_path: str | None = None


@dataclass(frozen=True, slots=True)
class ScanResult:
    inventory: Inventory
    findings: tuple[Finding, ...]
    incomplete_reasons: tuple[str, ...] = ()  # empty: every entry was fully inspected
    disabled_rules: tuple[str, ...] = ()  # rules switched off by configuration (shown in reports)
    manifest: ManifestState | None = None

    @property
    def complete(self) -> bool:
        return not self.incomplete_reasons

    def count(self, severity: Severity) -> int:
        return sum(1 for f in self.findings if f.severity is severity)

    def should_fail(self, fail_on: Severity | None) -> bool:
        """True when any finding is at or above ``fail_on`` (``None`` means never fail)."""
        return fail_on is not None and any(f.severity >= fail_on for f in self.findings)
