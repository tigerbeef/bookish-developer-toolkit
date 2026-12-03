"""Scan configuration, hard ceilings and validation.

Every limit that can be supplied by a user (command line or TOML file) passes through
:func:`validate`, which enforces the hard ceilings below. A ceiling is a safety bound, not a
default: configuration may tighten a limit freely and may raise it only up to the ceiling, and no
limit can be disabled (``None``/``0``/negative values are rejected).
"""

from __future__ import annotations

from dataclasses import dataclass, fields

from bookish_qa.errors import BookishError

DEFAULT_MAX_ENTRIES = 1_000_000
DEFAULT_MAX_DEPTH = 256

GIB = 1024**3
MIB = 1024**2

# -- hard ceilings (configuration cannot exceed these) ---------------------------------------------
MAX_CONFIG_BYTES = 64 * 1024
MAX_PATTERNS = 128  # per list (required / allowed)
MAX_PATTERN_LENGTH = 256  # characters
MAX_PATTERN_SEGMENTS = 16  # '/'-separated parts
MAX_PATTERN_DOUBLESTAR = 4  # '**' segments per pattern
MAX_PATTERN_WILDCARDS = 8  # '*', '?' and '[' per segment
MAX_TOTAL_PATTERN_SEGMENTS = 512  # across required + allowed
SCAN_ENTRIES_CEILING = 10_000_000
SCAN_DEPTH_CEILING = 1024
HASH_FILE_CEILING = 16 * GIB
HASH_TOTAL_CEILING = 64 * GIB
FILE_SIZE_CEILING = 1024 * GIB  # BQ007 threshold only; nothing is read

SEVERITY_NAMES = ("error", "warning", "info", "off")
# Findings from these rules protect the reader from unsafe or untrustworthy input; they can be
# re-graded but not switched off by configuration.
PROTECTED_RULES = frozenset(
    {"BQ010", "BQ100", "BQ101", "BQ102", "BQ104", "BQ105", "BQ106", "BQ108", "BQ201", "BQ206"}
)


class ConfigError(BookishError):
    """Invalid configuration (command line or TOML). Maps to exit code 2."""


@dataclass(frozen=True, slots=True)
class ZipLimits:
    """Resource limits for archive scans (docs/threat-model.md section 1)."""

    max_entries: int = 10_000
    max_central_directory_bytes: int = 16 * MIB
    max_comment_bytes: int = 4096
    max_name_bytes: int = 1024
    max_extra_bytes: int = 64 * 1024
    max_entry_bytes: int = GIB  # per entry, counted on real streamed output
    max_total_bytes: int = 2 * GIB  # per archive, counted on real streamed output
    max_ratio: int = 100  # uncompressed : compressed
    ratio_min_bytes: int = MIB  # ratio is not applied to smaller entries
    max_seconds: float | None = 60.0  # wall-clock budget for one archive; None disables it


# (minimum, ceiling) for every ZipLimits field that configuration may set.
ZIP_CEILINGS: dict[str, tuple[int, int]] = {
    "max_entries": (1, 100_000),
    "max_central_directory_bytes": (1024, 64 * MIB),
    "max_comment_bytes": (0, 65_535),
    "max_name_bytes": (16, 4096),
    "max_extra_bytes": (0, MIB),
    "max_entry_bytes": (1, 16 * GIB),
    "max_total_bytes": (1, 64 * GIB),
    "max_ratio": (1, 10_000),
    "ratio_min_bytes": (1, GIB),
}
ZIP_SECONDS_CEILING = (1.0, 3600.0)


@dataclass(frozen=True, slots=True)
class ScanConfig:
    max_entries: int = DEFAULT_MAX_ENTRIES
    max_depth: int = DEFAULT_MAX_DEPTH
    zip_limits: ZipLimits = ZipLimits()
    # File rules. Empty / None means the rule is off (nothing to enforce without a policy).
    required: tuple[str, ...] = ()  # BQ003: globs that must each match at least one file
    allowed: tuple[str, ...] = ()  # BQ006: if set, every file must match one of these globs
    max_file_size: int | None = None  # BQ007: bytes
    hash_max_bytes: int = GIB  # BQ005/BQ204: per-file cap for directory hashing
    hash_total_bytes: int = 4 * GIB  # total bytes hashed per directory scan (never exceeded)
    # M4
    severities: tuple[tuple[str, str], ...] = ()  # (rule id, error|warning|info|off), sorted
    manifest_path: str | None = None  # verify against this manifest file (BQ200-BQ206)


_UNITS = {"k": 1024, "m": MIB, "g": GIB}


def parse_size(text: str) -> int:
    """Bytes, with an optional K/M/G suffix (powers of 1024). Raises :class:`ValueError`."""
    raw = text.strip().lower()
    mult = _UNITS.get(raw[-1:], 1)
    digits = raw[:-1] if raw[-1:] in _UNITS else raw
    if not digits.isascii() or not digits.isdigit() or int(digits) < 1 or len(digits) > 15:
        raise ValueError(f"invalid size: {text[:40]!r} (use e.g. 500000, 20M, 2G)")
    return int(digits) * mult


def _shown(text: str) -> str:
    """A short, escaped rendering of untrusted text for error messages."""
    return ascii(text[:60]) + ("..." if len(text) > 60 else "")


def validate_pattern(pattern: str, where: str) -> str:
    """Reject glob patterns that are empty, unreasonably long or expensive to match."""
    if not isinstance(pattern, str) or not pattern.strip("/"):
        raise ConfigError(f"{where}: pattern must be a non-empty string")
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise ConfigError(f"{where}: pattern longer than {MAX_PATTERN_LENGTH} characters")
    if "\x00" in pattern or any(ord(c) < 32 for c in pattern):
        raise ConfigError(f"{where}: pattern contains control characters")
    segments = pattern.strip("/").split("/")
    if len(segments) > MAX_PATTERN_SEGMENTS:
        raise ConfigError(f"{where}: pattern has more than {MAX_PATTERN_SEGMENTS} segments")
    if sum(1 for s in segments if s == "**") > MAX_PATTERN_DOUBLESTAR:
        raise ConfigError(f"{where}: pattern has more than {MAX_PATTERN_DOUBLESTAR} '**' segments")
    for seg in segments:
        if seg != "**" and sum(seg.count(c) for c in "*?[") > MAX_PATTERN_WILDCARDS:
            raise ConfigError(
                f"{where}: a pattern segment has more than {MAX_PATTERN_WILDCARDS} wildcards"
            )
    return pattern


def validate_patterns(patterns: tuple[str, ...], where: str) -> tuple[str, ...]:
    if len(patterns) > MAX_PATTERNS:
        raise ConfigError(f"{where}: more than {MAX_PATTERNS} patterns")
    for pattern in patterns:
        validate_pattern(pattern, f"{where} {_shown(str(pattern))}")
    return patterns


def _int_in(name: str, value: object, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{name}: must be an integer")
    if not low <= value <= high:
        raise ConfigError(f"{name}: must be between {low} and {high}")
    return value


def validate(cfg: ScanConfig) -> ScanConfig:
    """Enforce every ceiling on ``cfg`` and return it. Raises :class:`ConfigError`."""
    _int_in("scan.max_entries", cfg.max_entries, 1, SCAN_ENTRIES_CEILING)
    _int_in("scan.max_depth", cfg.max_depth, 1, SCAN_DEPTH_CEILING)
    _int_in("hashing.max_file_bytes", cfg.hash_max_bytes, 1, HASH_FILE_CEILING)
    _int_in("hashing.max_total_bytes", cfg.hash_total_bytes, 1, HASH_TOTAL_CEILING)
    if cfg.max_file_size is not None:
        _int_in("files.max_file_size", cfg.max_file_size, 1, FILE_SIZE_CEILING)
    validate_patterns(cfg.required, "files.required")
    validate_patterns(cfg.allowed, "files.allowed")
    if len(cfg.required) + len(cfg.allowed) and (
        sum(len(p.strip("/").split("/")) for p in (*cfg.required, *cfg.allowed))
        > MAX_TOTAL_PATTERN_SEGMENTS
    ):
        raise ConfigError(
            f"files: more than {MAX_TOTAL_PATTERN_SEGMENTS} pattern segments in total"
        )
    zl = cfg.zip_limits
    for f in fields(ZipLimits):
        value = getattr(zl, f.name)
        if f.name == "max_seconds":
            low, high = ZIP_SECONDS_CEILING
            if (
                value is None
                or isinstance(value, bool)
                or not isinstance(value, int | float)
                or not low <= value <= high
            ):
                raise ConfigError(f"archive.max_seconds: must be a number from {low:g} to {high:g}")
            continue
        low_i, high_i = ZIP_CEILINGS[f.name]
        _int_in(f"archive.{f.name}", value, low_i, high_i)
    seen: set[str] = set()
    for rule_id, level in cfg.severities:
        if level not in SEVERITY_NAMES:
            raise ConfigError(f"rules.severity.{_shown(rule_id)}: must be one of {SEVERITY_NAMES}")
        if level == "off" and rule_id in PROTECTED_RULES:
            raise ConfigError(
                f"rules.severity.{rule_id}: this safety rule can be re-graded but not disabled"
            )
        if rule_id in seen:
            raise ConfigError(f"rules.severity.{rule_id}: given twice")
        seen.add(rule_id)
    return cfg
