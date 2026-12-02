"""Read-only directory source.

Safety properties (see docs/threat-model.md section 3):

* Child symlinks, Windows junctions and other name-surrogate reparse points are *recorded but
  never followed*, so a scan cannot leave the scan root through a link.
* Only the user-supplied root is resolved (once). Everything below it is enumerated with
  ``lstat`` semantics.
* Files are probed with a read-only, non-blocking, no-follow open and an ``fstat`` type check;
  contents are never read.
* Permission errors, vanished entries and entries that change type or size mid-scan are
  recorded as per-entry errors. They never abort the scan and never leak absolute paths.
"""

from __future__ import annotations

import os
import stat
from dataclasses import replace

from bookish_qa.config import DEFAULT_MAX_DEPTH, DEFAULT_MAX_ENTRIES
from bookish_qa.errors import InputError, LimitError
from bookish_qa.models import Entry, EntryKind, Inventory

_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
# Name-surrogate reparse tags: symbolic link and mount point (junction). Other reparse points
# (for example cloud placeholders) are treated as ordinary entries.
_NAME_SURROGATE_TAGS = frozenset({0xA000000C, 0xA0000003})
_FILE_ATTRIBUTE_OFFLINE = 0x1000
_FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x40000
_FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x400000
_MAY_TRIGGER_RECALL = (
    _FILE_ATTRIBUTE_REPARSE_POINT
    | _FILE_ATTRIBUTE_OFFLINE
    | _FILE_ATTRIBUTE_RECALL_ON_OPEN
    | _FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)

_PROBE_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_BINARY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)


def describe_error(exc: BaseException) -> str:
    """Short, path-free description of an OS error."""
    if isinstance(exc, FileNotFoundError):
        return "disappeared during scan"
    if isinstance(exc, PermissionError):
        return "permission denied"
    if isinstance(exc, NotADirectoryError):
        return "changed during scan (no longer a directory)"
    if isinstance(exc, OSError) and exc.strerror:
        return exc.strerror
    return type(exc).__name__


def _is_link(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    if getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT:
        return getattr(st, "st_reparse_tag", 0) in _NAME_SURROGATE_TAGS
    return False


def _may_trigger_recall(st: os.stat_result) -> bool:
    """True for placeholder-like files (cloud/offline/other reparse points).

    Opening such a file can make the OS download its content, so it is never opened.
    """
    return bool(getattr(st, "st_file_attributes", 0) & _MAY_TRIGGER_RECALL)


def _probe_file(path: str, expected_size: int) -> str | None:
    """Open read-only without following links; return an error description or ``None``."""
    try:
        fd = os.open(path, _PROBE_FLAGS)
    except OSError as exc:
        return describe_error(exc)
    try:
        st = os.fstat(fd)
    except OSError as exc:
        return describe_error(exc)
    finally:
        os.close(fd)
    if not stat.S_ISREG(st.st_mode):
        return "changed during scan (no longer a regular file)"
    if st.st_size != expected_size:
        return "changed during scan (size differs)"
    return None


class DirSource:
    """Enumerate a directory tree into an :class:`Inventory` without modifying anything."""

    kind = "directory"

    def __init__(
        self,
        root: str | os.PathLike[str],
        *,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        max_depth: int = DEFAULT_MAX_DEPTH,
    ) -> None:
        raw = os.fspath(root)
        try:
            st = os.stat(raw)  # the root itself may be a link; it is followed exactly once
        except FileNotFoundError as exc:
            raise InputError("cannot access scan path: does not exist") from exc
        except OSError as exc:
            raise InputError(f"cannot access scan path: {describe_error(exc)}") from exc
        if not stat.S_ISDIR(st.st_mode):
            raise InputError(
                "scan path is not a directory (archive scanning is planned for a later milestone)"
            )
        self._root = os.path.realpath(raw)
        self.root_name = os.path.basename(self._root.rstrip("\\/")) or "<root>"
        self._max_entries = max_entries
        self._max_depth = max_depth

    def inventory(self) -> Inventory:
        entries = self._walk()
        ordered = tuple(sorted(entries.values(), key=lambda e: e.path))
        return Inventory(root_name=self.root_name, source_kind=self.kind, entries=ordered)

    # -- internals -------------------------------------------------------------------------

    def _walk(self) -> dict[str, Entry]:
        entries: dict[str, Entry] = {}
        stack: list[tuple[str, str, int]] = [(self._root, "", 0)]
        while stack:
            abs_dir, rel_dir, depth = stack.pop()
            if rel_dir:
                problem = self._directory_problem(abs_dir)
                if problem:
                    self._mark(entries, rel_dir, problem)
                    continue
            try:
                with os.scandir(abs_dir) as it:
                    children = sorted(it, key=lambda e: e.name)
            except OSError as exc:
                if not rel_dir:
                    raise InputError(f"cannot read scan root: {describe_error(exc)}") from exc
                self._mark(entries, rel_dir, describe_error(exc))
                continue
            for child in children:
                rel = f"{rel_dir}/{child.name}" if rel_dir else child.name
                entry, descend = self._classify(child, rel)
                entries[rel] = entry
                if len(entries) > self._max_entries:
                    raise LimitError(f"entry limit exceeded ({self._max_entries}); scan aborted")
                if descend:
                    if depth + 1 > self._max_depth:
                        msg = "maximum directory depth exceeded; not inspected"
                        entries[rel] = replace(entry, error=msg)
                    else:
                        stack.append((child.path, rel, depth + 1))
        return entries

    @staticmethod
    def _mark(entries: dict[str, Entry], rel: str, error: str) -> None:
        current = entries.get(rel)
        if current is not None:
            entries[rel] = replace(current, error=error)

    @staticmethod
    def _directory_problem(path: str) -> str | None:
        """Re-check just before descending (shrinks, but cannot eliminate, the TOCTOU window)."""
        try:
            st = os.lstat(path)
        except OSError as exc:
            return describe_error(exc)
        if _is_link(st) or not stat.S_ISDIR(st.st_mode):
            return "changed during scan (no longer a directory)"
        return None

    @staticmethod
    def _classify(child: os.DirEntry[str], rel: str) -> tuple[Entry, bool]:
        try:
            st = child.stat(follow_symlinks=False)
        except OSError as exc:
            return Entry(rel, EntryKind.OTHER, error=describe_error(exc)), False
        if _is_link(st):
            return Entry(rel, EntryKind.SYMLINK), False  # target is never read or reported
        if stat.S_ISDIR(st.st_mode):
            return Entry(rel, EntryKind.DIRECTORY), True
        if stat.S_ISREG(st.st_mode):
            if _may_trigger_recall(st):
                # Not opened: avoids unintended cloud downloads. Listed with its reported size.
                return Entry(rel, EntryKind.FILE, size=st.st_size), False
            error = _probe_file(child.path, st.st_size)
            return Entry(rel, EntryKind.FILE, size=st.st_size, error=error), False
        return Entry(rel, EntryKind.OTHER), False
