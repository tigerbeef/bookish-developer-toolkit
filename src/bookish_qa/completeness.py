"""Complete versus incomplete inspection.

A finding-free report is only meaningful if everything was actually examined. This module lists,
deterministically, what was *not* verified. Findings are about what was seen; these reasons are
about what could not be seen, and must never be presented as validated content.
"""

from __future__ import annotations

from collections import Counter

from bookish_qa.models import Inventory


def _plural(n: int, text: str) -> str:
    return f"{n} {text}"


def incomplete_reasons(inv: Inventory) -> tuple[str, ...]:
    """Reasons the inspection was incomplete; an empty tuple means it was complete."""
    reasons: list[str] = []
    if inv.source_kind == "directory":
        failed = sum(1 for e in inv.entries if e.error)
        if failed:
            reasons.append(_plural(failed, "entries could not be inspected (see BQ010)"))
        unhashed = sum(1 for e in inv.entries if e.unhashed)
        if unhashed:
            reasons.append(
                _plural(
                    unhashed, "files could not be hashed, so duplicate detection (BQ005) is partial"
                )
            )
        return tuple(reasons)

    codes = Counter(i.code for i in inv.issues)
    if codes["invalid"] or codes["unsupported"]:
        reasons.append("archive structure problems prevented full inspection (see BQ108)")
    if codes["limit"]:
        reasons.append("a resource limit or the time budget stopped inspection (see BQ102)")
    skipped: Counter[str] = Counter()
    stopped = 0
    nested = 0
    special = 0
    for e in inv.entries:
        a = e.archive
        if a is None:
            continue
        if a.skipped and a.skipped != "directory":
            skipped[a.skipped] += 1
        if a.special:
            special += 1
        if a.nested:
            nested += 1
        if a.ratio_exceeded or a.size_mismatch or a.corrupt or a.limit:
            stopped += 1
    labels = {
        "encrypted": "encrypted entries (content not verified)",
        "unsupported compression method": "entries with an unsupported compression method",
        "unsupported feature": "entries needing an unsupported ZIP feature",
        "damaged structure": "entries with damaged headers",
        "declared size over limit": "entries over the size limit (not read)",
        "total size budget exhausted": "entries skipped after the total size budget ran out",
        "time budget exhausted": "entries skipped after the time budget ran out",
    }
    for key, text in labels.items():
        if skipped[key]:
            reasons.append(_plural(skipped[key], text))
    if stopped:
        reasons.append(_plural(stopped, "entries failed verification or were stopped early"))
    if special:
        reasons.append(_plural(special, "special entries (content not read)"))
    if nested:
        reasons.append(_plural(nested, "nested archives (content not scanned)"))
    return tuple(reasons)
