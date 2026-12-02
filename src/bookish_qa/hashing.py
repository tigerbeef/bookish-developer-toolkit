"""Duplicate-detection hashing stage (BQ005) for directory scans.

Runs between inventory and rules. Only files that share a size with at least one other file are
hashed (a unique size cannot be a duplicate), always through :func:`safefs.sha256_contained`, with a
per-file and a total byte budget. Anything not hashed is recorded on the entry (``unhashed``) and
surfaces as an incomplete-inspection reason; it is never silently skipped.
"""

from __future__ import annotations

import os
from collections import defaultdict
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


def hash_candidates(root: str | os.PathLike[str], inv: Inventory, cfg: ScanConfig) -> Inventory:
    by_size: dict[int, list[Entry]] = defaultdict(list)
    for e in inv.entries:
        if e.kind is EntryKind.FILE and not e.error and e.size:
            by_size[e.size].append(e)
    updates: dict[str, Entry] = {}
    spent = 0
    unavailable = False
    for size in sorted(by_size):
        group = by_size[size]
        if len(group) < 2:
            continue
        for e in sorted(group, key=lambda x: x.path):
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
