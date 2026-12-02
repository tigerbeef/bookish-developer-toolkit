"""Scan orchestration: source -> inventory -> rules -> result."""

from __future__ import annotations

import os

from bookish_qa.config import ScanConfig
from bookish_qa.models import ScanResult
from bookish_qa.rules import run_rules
from bookish_qa.sources import DirSource


def scan_directory(path: str | os.PathLike[str], config: ScanConfig | None = None) -> ScanResult:
    """Scan a directory tree read-only. Raises :class:`bookish_qa.errors.InputError`."""
    cfg = config or ScanConfig()
    source = DirSource(path, max_entries=cfg.max_entries, max_depth=cfg.max_depth)
    inventory = source.inventory()
    return ScanResult(inventory=inventory, findings=tuple(run_rules(inventory)))
