"""Hashing stage for directory scans (BQ005 duplicates, BQ204 manifest verification, generation).

Runs between inventory and rules. By default only files that share a size with at least one other
file are hashed (a unique size cannot be a duplicate); files a manifest declares are added, and
manifest generation hashes every file. All reads go through :func:`safefs.sha256_contained` under a
per-file and a total byte budget; a read is limited to the size recorded at listing time, so the
total number of bytes read can never exceed ``hash_total_bytes`` (KL-050). Anything not hashed is
recorded on the entry (``unhashed``) and surfaces as an incomplete-inspection reason; it is never
silently skipped.
"""

from __future__ import annotations

import os
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import replace as evolve

from bookish_qa.config import ScanConfig
from bookish_qa.errors import LimitError
from bookish_qa.models import Entry, EntryKind, Inventory
from bookish_qa.safefs import (
    ContainmentError,
    ContainmentUnavailableError,
    FileChangedError,
    sha256_contained,
)


def hash_candidates(
    root: str | os.PathLike[str],
    inv: Inventory,
    cfg: ScanConfig,
    *,
    wanted: Mapping[str, int] | None = None,
    all_files: bool = False,
) -> Inventory:
    """Annotate entries with ``sha256`` / ``unhashed``.

    ``wanted`` maps a path to the size a manifest declares for it; such a file is hashed only if its
    actual size matches (a different size already proves a mismatch). ``all_files`` hashes every
    regular file (manifest generation).
    """
    eligible = [
        e for e in inv.entries if e.kind is EntryKind.FILE and not e.error and e.size is not None
    ]
    by_size: dict[int, list[Entry]] = defaultdict(list)
    for e in eligible:
        if e.size:
            by_size[e.size].append(e)
    chosen: dict[str, Entry] = {}
    for group in by_size.values():
        if len(group) >= 2:
            chosen.update((e.path, e) for e in group)
    for e in eligible:
        if all_files or (wanted is not None and wanted.get(e.path) == e.size):
            chosen[e.path] = e
    updates: dict[str, Entry] = {}
    spent = 0
    unavailable = False
    for e in sorted(chosen.values(), key=lambda x: (x.size or 0, x.path)):
        size = e.size or 0
        reason: str | None = None
        digest: str | None = None
        if unavailable:
            reason = "containment unavailable on this platform"
        elif size > cfg.hash_max_bytes:
            reason = "file over the hashing size limit"
        elif spent + size > cfg.hash_total_bytes:
            reason = "hashing byte budget exhausted"
        else:
            spent += size
            try:
                digest = sha256_contained(
                    root, e.path, max_bytes=cfg.hash_max_bytes, expected_size=size
                )
            except FileChangedError:
                reason = "file changed while it was being hashed"
            except ContainmentUnavailableError:
                unavailable = True
                reason = "containment unavailable on this platform"
            except ContainmentError:
                reason = "path could not be opened safely (link, swap or not a regular file)"
            except LimitError:
                reason = "file grew past the hashing size limit"
            except OSError:
                reason = "read error"
        updates[e.path] = evolve(e, sha256=digest, unhashed=reason)
    if not updates:
        return inv
    entries = tuple(updates.get(e.path, e) for e in inv.entries)
    return evolve(inv, entries=entries)
