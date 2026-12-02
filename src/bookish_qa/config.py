"""Scan configuration. M1 exposes safety limits only; TOML rule config arrives in M4."""

from __future__ import annotations

from dataclasses import dataclass

DEFAULT_MAX_ENTRIES = 1_000_000
DEFAULT_MAX_DEPTH = 256


@dataclass(frozen=True, slots=True)
class ScanConfig:
    max_entries: int = DEFAULT_MAX_ENTRIES
    max_depth: int = DEFAULT_MAX_DEPTH
