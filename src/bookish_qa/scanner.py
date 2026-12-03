"""Scan orchestration: source -> inventory -> rules -> result."""

from __future__ import annotations

import os
import stat

from bookish_qa.completeness import incomplete_reasons
from bookish_qa.config import ScanConfig
from bookish_qa.errors import InputError
from bookish_qa.hashing import hash_candidates
from bookish_qa.manifest import load_manifest
from bookish_qa.models import ManifestState, ScanResult
from bookish_qa.rules import disabled_rules, run_rules
from bookish_qa.sources import DirSource, Source, ZipSource
from bookish_qa.sources.directory import describe_error


def _finish(
    source: Source,
    cfg: ScanConfig,
    hash_root: str | os.PathLike[str] | None = None,
    manifest: ManifestState | None = None,
) -> ScanResult:
    inventory = source.inventory()
    if hash_root is not None:
        wanted = {e.path: e.size for e in manifest.entries} if manifest else None
        inventory = hash_candidates(hash_root, inventory, cfg, wanted=wanted)
    return ScanResult(
        inventory=inventory,
        findings=tuple(run_rules(inventory, cfg, manifest)),
        incomplete_reasons=incomplete_reasons(inventory, manifest),
        disabled_rules=disabled_rules(cfg),
        manifest=manifest,
    )


def scan_directory(path: str | os.PathLike[str], config: ScanConfig | None = None) -> ScanResult:
    """Scan a directory tree read-only. Raises :class:`bookish_qa.errors.InputError`."""
    cfg = config or ScanConfig()
    source = DirSource(path, max_entries=cfg.max_entries, max_depth=cfg.max_depth)
    manifest = load_manifest(cfg.manifest_path, os.fspath(path)) if cfg.manifest_path else None
    return _finish(source, cfg, hash_root=path, manifest=manifest)


def scan_zip(path: str | os.PathLike[str], config: ScanConfig | None = None) -> ScanResult:
    """Inspect a ZIP archive without extracting it. Raises :class:`InputError` if not a ZIP."""
    cfg = config or ScanConfig()
    manifest = load_manifest(cfg.manifest_path) if cfg.manifest_path else None
    return _finish(ZipSource(path, limits=cfg.zip_limits), cfg, manifest=manifest)


def scan_path(path: str | os.PathLike[str], config: ScanConfig | None = None) -> ScanResult:
    """Scan a directory or a ZIP file, chosen by what the path is."""
    try:
        is_dir = stat.S_ISDIR(os.stat(path).st_mode)
    except FileNotFoundError as exc:
        raise InputError("cannot access scan path: does not exist") from exc
    except OSError as exc:
        raise InputError(f"cannot access scan path: {describe_error(exc)}") from exc
    return scan_directory(path, config) if is_dir else scan_zip(path, config)
