"""Archive rules BQ100-BQ108 (ZIP inventories). Pure functions over an :class:`Inventory`.

The ZIP source gathers facts; these rules judge them. Nothing here touches the filesystem.
"""

from __future__ import annotations

import unicodedata
from collections import defaultdict
from collections.abc import Iterator

from bookish_qa.models import ArchiveFacts, Entry, Finding, Inventory, Severity


def _archived(inv: Inventory) -> Iterator[tuple[Entry, ArchiveFacts]]:
    for e in inv.entries:
        if e.archive is not None:
            yield e, e.archive


def bq100_unsafe_path(inv: Inventory) -> Iterator[Finding]:
    for e, a in _archived(inv):
        if not a.unsafe:
            continue
        only_backslash = a.unsafe == ("backslash separator",)
        yield Finding(
            "BQ100",
            Severity.WARNING if only_backslash else Severity.ERROR,
            "Unsafe entry name: " + ", ".join(a.unsafe) + ".",
            e.path,
            "Rebuild the archive with relative, forward-slash paths that stay inside the folder.",
        )


def bq101_compression_ratio(inv: Inventory) -> Iterator[Finding]:
    for e, a in _archived(inv):
        if a.ratio_exceeded:
            ratio = (a.actual_size or 0) // max(a.compressed_size, 1)
            yield Finding(
                "BQ101",
                Severity.ERROR,
                f"Compression ratio is at least {ratio}:1 on streamed data (possible zip bomb).",
                e.path,
                "Do not extract this archive; rebuild it from trusted sources.",
            )
    for issue in inv.issues:
        if issue.code == "ratio":
            yield Finding("BQ101", Severity.ERROR, issue.message, None)


_LIMIT_TEXT = {
    "declared-size": "declares a size over the per-entry limit",
    "entry-bytes": "expanded past the per-entry size limit while streaming",
    "total-bytes": "hit the total decompressed size limit while streaming",
    "time": "was still being read when the time budget ran out",
}


def bq102_limits(inv: Inventory) -> Iterator[Finding]:
    for e, a in _archived(inv):
        if a.limit:
            yield Finding(
                "BQ102",
                Severity.ERROR,
                f"Entry {_LIMIT_TEXT.get(a.limit, 'exceeded a limit')}; inspection stopped.",
                e.path,
                "Split or shrink the content, or raise the limit deliberately.",
            )
    for issue in inv.issues:
        if issue.code == "limit":
            yield Finding("BQ102", Severity.ERROR, issue.message, None)


def bq103_encrypted(inv: Inventory) -> Iterator[Finding]:
    for e, a in _archived(inv):
        if a.encrypted:
            yield Finding(
                "BQ103",
                Severity.WARNING,
                "Encrypted entry; its content cannot be verified.",
                e.path,
                "Ship products unencrypted, or document the password separately.",
            )


def bq104_integrity(inv: Inventory) -> Iterator[Finding]:
    for e, a in _archived(inv):
        if a.crc_ok is False:
            msg = "CRC-32 mismatch: content is corrupt."
        elif a.size_mismatch:
            msg = "Declared size differs from the actual decompressed size."
        elif a.corrupt:
            msg = "Compressed data is corrupt or truncated."
        else:
            continue
        yield Finding("BQ104", Severity.ERROR, msg, e.path, "Re-create the archive.")


def _collision_key(path: str) -> str:
    return unicodedata.normalize("NFC", path.rstrip("/")).casefold()


def bq105_duplicates(inv: Inventory) -> Iterator[Finding]:
    exact: dict[str, int] = defaultdict(int)
    folded: dict[str, set[str]] = defaultdict(set)
    for e, _ in _archived(inv):
        exact[e.path] += 1
        folded[_collision_key(e.path)].add(e.path)
    for path, count in sorted(exact.items()):
        if count > 1:
            yield Finding(
                "BQ105",
                Severity.ERROR,
                f"Duplicate entry name (appears {count} times); extraction order decides "
                "which one wins.",
                path,
                "Keep a single entry per name.",
            )
    for _, variants in sorted(folded.items()):
        names = sorted(variants)
        if len(names) > 1:
            yield Finding(
                "BQ105",
                Severity.WARNING,
                f"Names differ only by case or Unicode form ({len(names)} variants); they "
                "collide on case-insensitive filesystems.",
                names[0],
                "Rename so each name is unique ignoring case.",
            )


def bq106_special_entries(inv: Inventory) -> Iterator[Finding]:
    for e, a in _archived(inv):
        if a.special:
            yield Finding(
                "BQ106",
                Severity.ERROR,
                f"Special entry ({a.special}); unsafe to extract.",
                e.path,
                "Remove it; ship regular files and directories only.",
            )


def bq107_nested_archive(inv: Inventory) -> Iterator[Finding]:
    for e, a in _archived(inv):
        if a.nested:
            yield Finding(
                "BQ107",
                Severity.WARNING,
                f"Nested archive ({a.nested}); its content is not scanned.",
                e.path,
                "Scan the inner archive separately or ship its contents directly.",
            )


def bq108_invalid_zip(inv: Inventory) -> Iterator[Finding]:
    for issue in inv.issues:
        if issue.code in {"invalid", "unsupported"}:
            yield Finding("BQ108", Severity.ERROR, issue.message, None)
    for e, a in _archived(inv):
        if a.skipped == "unsupported feature":
            yield Finding(
                "BQ108",
                Severity.WARNING,
                "Entry needs an unsupported ZIP feature (patched data or a newer format "
                "version); content not verified.",
                e.path,
                "Re-create the archive with a standard tool.",
            )
        if a.skipped == "unsupported compression method":
            yield Finding(
                "BQ108",
                Severity.WARNING,
                f"Unsupported compression method {a.method}; content not verified.",
                e.path,
                "Re-create the archive with STORED or DEFLATE.",
            )
