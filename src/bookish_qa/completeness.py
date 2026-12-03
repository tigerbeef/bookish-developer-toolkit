"""Complete versus incomplete inspection.

A finding-free report is only meaningful if everything was actually examined. This module lists,
deterministically, what was *not* verified. Findings are about what was seen; these reasons are
about what could not be seen, and must never be presented as validated content.
"""

from __future__ import annotations

from collections import Counter

from bookish_qa.models import EntryKind, Inventory, ManifestState


def _plural(n: int, text: str) -> str:
    return f"{n} {text}"


def _manifest_reasons(inv: Inventory, manifest: ManifestState) -> list[str]:
    if manifest.status == "missing":
        return ["the manifest could not be read, so verification was not performed (see BQ200)"]
    if manifest.status == "invalid":
        return ["the manifest is invalid, so verification was not performed (see BQ201)"]
    declared = {e.path: e.size for e in manifest.entries}
    unverified = sum(
        1
        for e in inv.entries
        if e.kind is EntryKind.FILE
        and e.sha256 is None
        and e.unhashed is None  # directory files that failed to hash are already listed
        and not e.error
        and declared.get(e.path) == e.size
    )
    if unverified:
        return [_plural(unverified, "declared files could not be hash-verified (see BQ204)")]
    return []


def incomplete_reasons(inv: Inventory, manifest: ManifestState | None = None) -> tuple[str, ...]:
    """Reasons the inspection was incomplete; an empty tuple means it was complete."""
    reasons = _inventory_reasons(inv)
    if manifest is not None:
        reasons.extend(_manifest_reasons(inv, manifest))
    return tuple(reasons)


def _inventory_reasons(inv: Inventory) -> list[str]:
    reasons: list[str] = []
    if inv.source_kind == "directory":
        failed = sum(1 for e in inv.entries if e.error)
        if failed:
            reasons.append(_plural(failed, "entries could not be inspected (see BQ010)"))
        unhashed = sum(1 for e in inv.entries if e.unhashed)
        if unhashed:
            reasons.append(
                _plural(
                    unhashed,
                    "files could not be hashed, so hash-based checks "
                    "(BQ005 duplicates, BQ204 manifest) are partial",
                )
            )
        return reasons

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
    return reasons
