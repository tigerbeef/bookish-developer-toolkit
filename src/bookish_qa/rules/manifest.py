"""Manifest rules BQ200-BQ206. Pure functions over the inventory and the parsed manifest state.

They run only when a manifest was requested (``--manifest`` / ``manifest.path``). Hash and size
comparisons use what the source verified: directory hashes come from the contained hashing stage,
ZIP hashes from the CRC-verified stream. An entry that could not be hashed is never reported as a
mismatch; the scan is marked incomplete instead (see ``completeness``).
"""

from __future__ import annotations

from collections.abc import Iterator

from bookish_qa.models import EntryKind, Finding, Inventory, ManifestState, Severity


def _files(inv: Inventory) -> dict[str, tuple[int | None, str | None]]:
    return {
        e.path: (e.size, e.sha256)
        for e in inv.entries
        if e.kind is EntryKind.FILE and not (e.error and e.size is None)
    }


def bq200_missing(inv: Inventory, manifest: ManifestState) -> Iterator[Finding]:
    del inv
    if manifest.status == "missing":
        yield Finding(
            "BQ200", Severity.ERROR, f"Manifest not available: {manifest.reason}.", None,
            "Check the --manifest path; verification was not performed.",
        )  # fmt: skip


def bq201_invalid(inv: Inventory, manifest: ManifestState) -> Iterator[Finding]:
    del inv
    for p in manifest.problems:
        if p.code == "BQ201":
            yield Finding(
                "BQ201", Severity.ERROR, p.message, None,
                "Regenerate it with 'bookish-qa manifest generate'; nothing was verified.",
            )  # fmt: skip


def bq202_declared_missing(inv: Inventory, manifest: ManifestState) -> Iterator[Finding]:
    if manifest.status != "loaded":
        return
    present = _files(inv)
    for e in manifest.entries:
        if e.path not in present:
            yield Finding(
                "BQ202", Severity.ERROR, "Declared in the manifest but not present as a file.",
                e.path, "Restore the file or regenerate the manifest.",
            )  # fmt: skip


def bq203_undeclared(inv: Inventory, manifest: ManifestState) -> Iterator[Finding]:
    if manifest.status != "loaded":
        return
    declared = {e.path for e in manifest.entries}
    for path in sorted(_files(inv)):
        if path not in declared and path != manifest.self_path:
            yield Finding(
                "BQ203", Severity.WARNING, "File is not declared in the manifest.", path,
                "Remove it or regenerate the manifest.",
            )  # fmt: skip


def bq204_hash_mismatch(inv: Inventory, manifest: ManifestState) -> Iterator[Finding]:
    if manifest.status != "loaded":
        return
    present = _files(inv)
    for e in manifest.entries:
        size, digest = present.get(e.path, (None, None))
        if size == e.size and digest is not None and digest != e.sha256:
            yield Finding(
                "BQ204", Severity.ERROR,
                f"SHA-256 differs from the manifest (expected {e.sha256[:12]}..., "
                f"actual {digest[:12]}...).", e.path,
                "The file was changed after the manifest was made.",
            )  # fmt: skip


def bq205_size_mismatch(inv: Inventory, manifest: ManifestState) -> Iterator[Finding]:
    if manifest.status != "loaded":
        return
    present = _files(inv)
    for e in manifest.entries:
        size, _ = present.get(e.path, (None, None))
        if size is not None and size != e.size:
            yield Finding(
                "BQ205", Severity.ERROR, f"Size is {size} bytes; the manifest declares {e.size}.",
                e.path, "The file was changed after the manifest was made.",
            )  # fmt: skip


def bq206_unsafe_paths(inv: Inventory, manifest: ManifestState) -> Iterator[Finding]:
    del inv
    for p in manifest.problems:
        if p.code == "BQ206":
            yield Finding(
                "BQ206", Severity.ERROR, p.message, None,
                "Offending declaration: " + ascii(p.path[:200]) if p.path is not None else None,
            )  # fmt: skip
