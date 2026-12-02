"""Scan orchestration: source -> inventory -> rules -> result."""

from __future__ import annotations

import os
import stat

from bookish_qa.completeness import incomplete_reasons
from bookish_qa.config import ScanConfig
from bookish_qa.errors import InputError
from bookish_qa.models import ScanResult
from bookish_qa.rules import run_rules
from bookish_qa.sources import DirSource, Source, ZipSource
from bookish_qa.sources.directory import describe_error


def _finish(source: Source) -> ScanResult:
    inventory = source.inventory()
    return ScanResult(
        inventory=inventory,
        findings=tuple(run_rules(inventory)),
        incomplete_reasons=incomplete_reasons(inventory),
    )


def scan_directory(path: str | os.PathLike[str], config: ScanConfig | None = None) -> ScanResult:
    """Scan a directory tree read-only. Raises :class:`bookish_qa.errors.InputError`."""
    cfg = config or ScanConfig()
    return _finish(DirSource(path, max_entries=cfg.max_entries, max_depth=cfg.max_depth))


def scan_zip(path: str | os.PathLike[str], config: ScanConfig | None = None) -> ScanResult:
    """Inspect a ZIP archive without extracting it. Raises :class:`InputError` if not a ZIP."""
    cfg = config or ScanConfig()
    return _finish(ZipSource(path, limits=cfg.zip_limits))


def scan_path(path: str | os.PathLike[str], config: ScanConfig | None = None) -> ScanResult:
    """Scan a directory or a ZIP file, chosen by what the path is."""
    try:
        is_dir = stat.S_ISDIR(os.stat(path).st_mode)
    except FileNotFoundError as exc:
        raise InputError("cannot access scan path: does not exist") from exc
    except OSError as exc:
        raise InputError(f"cannot access scan path: {describe_error(exc)}") from exc
    return scan_directory(path, config) if is_dir else scan_zip(path, config)
