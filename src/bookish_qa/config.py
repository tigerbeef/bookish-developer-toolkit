"""Scan configuration. M1 exposes safety limits only; TOML rule config arrives in M4."""

from __future__ import annotations

from dataclasses import dataclass

DEFAULT_MAX_ENTRIES = 1_000_000
DEFAULT_MAX_DEPTH = 256


@dataclass(frozen=True, slots=True)
class ZipLimits:
    """Resource limits for archive scans (docs/threat-model.md section 1)."""

    max_entries: int = 10_000
    max_central_directory_bytes: int = 16 * 1024 * 1024
    max_comment_bytes: int = 4096
    max_name_bytes: int = 1024
    max_extra_bytes: int = 64 * 1024
    max_entry_bytes: int = 1024**3  # per entry, counted on real streamed output
    max_total_bytes: int = 2 * 1024**3  # per archive, counted on real streamed output
    max_ratio: int = 100  # uncompressed : compressed
    ratio_min_bytes: int = 1024 * 1024  # ratio is not applied to smaller entries
    max_seconds: float | None = 60.0  # wall-clock budget for one archive; None disables it


@dataclass(frozen=True, slots=True)
class ScanConfig:
    max_entries: int = DEFAULT_MAX_ENTRIES
    max_depth: int = DEFAULT_MAX_DEPTH
    zip_limits: ZipLimits = ZipLimits()
    # M3 file rules. Empty / None means the rule is off (nothing to enforce without a policy).
    required: tuple[str, ...] = ()  # BQ003: globs that must each match at least one file
    allowed: tuple[str, ...] = ()  # BQ006: if set, every file must match one of these globs
    max_file_size: int | None = None  # BQ007: bytes
    hash_max_bytes: int = 1024**3  # BQ005: per-file cap for directory hashing
    hash_total_bytes: int = 4 * 1024**3  # BQ005: total bytes hashed per directory scan
