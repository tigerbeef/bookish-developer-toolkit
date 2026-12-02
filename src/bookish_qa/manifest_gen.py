"""Manifest generation: inventory a directory or ZIP and produce canonical manifest bytes.

Generation refuses to produce a manifest it cannot stand behind. A manifest that silently omitted
an unreadable file, a link, an encrypted entry or an unhashable file would later "verify" a product
that was never fully inspected, so every condition below stops generation with an explanation:

* an entry that could not be inspected, a symbolic link/junction/special file, or (ZIP) a damaged,
  truncated or over-limit archive structure;
* a regular file whose SHA-256 could not be computed (over a hashing limit, changed while being
  read, containment refused, encrypted or corrupt archive entry);
* an unsafe or duplicate path.

All directory content reads go through ``safefs`` (via the hashing stage); ZIP hashes come from the
CRC-verified stream. Nothing is extracted and the source is never modified.
"""

from __future__ import annotations

import os
import stat
from collections import Counter

from bookish_qa.config import ScanConfig
from bookish_qa.errors import BookishError, InputError
from bookish_qa.hashing import hash_candidates
from bookish_qa.manifest import MAX_MANIFEST_ENTRIES, path_problems, serialize_manifest
from bookish_qa.models import Entry, EntryKind, Inventory, ManifestEntry
from bookish_qa.sources import DirSource, ZipSource
from bookish_qa.sources.directory import describe_error

_SHOW = 5


class ManifestGenerationError(BookishError):
    """A trustworthy manifest cannot be generated from this source (exit code 3)."""


def _refusals(inv: Inventory) -> list[str]:
    reasons: list[str] = []
    counts = Counter(e.path for e in inv.entries)
    for issue in inv.issues:
        if issue.code in ("invalid", "unsupported", "limit", "ratio"):
            reasons.append(f"archive problem ({issue.code}): {issue.message}")
    for e in inv.entries:
        if e.error:
            reasons.append(f"{e.path}: could not be inspected")
        elif e.kind in (EntryKind.SYMLINK, EntryKind.OTHER):
            reasons.append(f"{e.path}: is a link or special file (not a regular file)")
        elif e.kind is EntryKind.FILE:
            if counts[e.path] > 1:
                reasons.append(f"{e.path}: appears more than once")
            bad = path_problems(e.path)
            if bad:
                reasons.append(f"{e.path}: unsafe path ({bad[0]})")
            if e.unhashed:
                reasons.append(f"{e.path}: not hashed ({e.unhashed})")
            elif e.sha256 is None:
                skipped = e.archive.skipped if e.archive and e.archive.skipped else "not verified"
                reasons.append(f"{e.path}: content could not be hashed ({skipped})")
            elif e.size is None:
                reasons.append(f"{e.path}: size unknown")
    return reasons


def _entries(inv: Inventory) -> list[ManifestEntry]:
    files: list[Entry] = [e for e in inv.entries if e.kind is EntryKind.FILE]
    return [ManifestEntry(e.path, e.size or 0, e.sha256 or "") for e in files]


def build_manifest(
    path: str | os.PathLike[str], cfg: ScanConfig | None = None
) -> tuple[bytes, int]:
    """Return ``(manifest bytes, number of files)`` for a directory or ZIP archive.

    Raises :class:`InputError` for an unreadable source and :class:`ManifestGenerationError` when
    a trustworthy manifest cannot be produced.
    """
    config = cfg or ScanConfig()
    try:
        is_dir = stat.S_ISDIR(os.stat(path).st_mode)
    except FileNotFoundError as exc:
        raise InputError("cannot access source: does not exist") from exc
    except OSError as exc:
        raise InputError(f"cannot access source: {describe_error(exc)}") from exc
    if is_dir:
        inv = DirSource(
            path, max_entries=config.max_entries, max_depth=config.max_depth
        ).inventory()
        inv = hash_candidates(path, inv, config, all_files=True)
    else:
        inv = ZipSource(path, limits=config.zip_limits).inventory()
    reasons = _refusals(inv)
    if reasons:
        shown = "; ".join(reasons[:_SHOW])
        more = f" (and {len(reasons) - _SHOW} more)" if len(reasons) > _SHOW else ""
        raise ManifestGenerationError(
            f"cannot generate a trustworthy manifest: {shown}{more}. "
            "Fix these, or raise the [hashing] limits if files were too large to hash."
        )
    entries = _entries(inv)
    if len(entries) > MAX_MANIFEST_ENTRIES:
        raise ManifestGenerationError(
            f"too many files for a manifest (limit {MAX_MANIFEST_ENTRIES})"
        )
    return serialize_manifest(entries), len(entries)
