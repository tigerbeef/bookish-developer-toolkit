"""Contained, read-only file access: the only sanctioned way to read file *contents*.

Directory enumeration in ``sources/directory.py`` is path-based (KL-015). Anything that reads
content (SHA-256 hashing in M3, future content checks) must go through :func:`open_contained`,
which refuses rather than degrades when containment cannot be guaranteed:

* **POSIX** (needs ``O_NOFOLLOW``, ``O_DIRECTORY`` and ``dir_fd`` support): the root is opened once
  and every path component is then opened *relative to the previous directory descriptor* with
  ``O_NOFOLLOW``. After the root descriptor exists no path is ever resolved again, so replacing a
  directory with a symlink mid-walk cannot redirect the walk.
* **Windows** (``ctypes`` + kernel32, standard library only): the file is opened with
  ``FILE_FLAG_OPEN_REPARSE_POINT`` and then *verified through the handle*: it must not be a
  reparse point or directory, and ``GetFinalPathNameByHandleW`` must equal exactly the expected
  ``<root final path>\\<components>``. A junction, symlink or 8.3 alias anywhere on the path makes
  the final path differ and the open is refused. This is an after-the-fact check on the real
  handle, not a pre-check, so there is no check-then-use window; the file *was* opened read-only
  but nothing is read from a refused handle.
* Anything else raises :class:`ContainmentUnavailableError`. Callers must not fall back to
  an uncontained plain open; a test enforces that this module contains none.

Not covered (documented in KL-015): hard links, bind/mount points that are not reparse points,
and a hostile *root* (the root is trusted and resolved once by the caller).
"""

from __future__ import annotations

import hashlib
import os
import stat
import sys
from collections.abc import Callable

from bookish_qa.errors import BookishError, LimitError

_CHUNK = 64 * 1024


class ContainmentError(BookishError):
    """A path was refused because it is not safely contained under the root."""


class ContainmentUnavailableError(ContainmentError):
    """This platform cannot provide the containment guarantee; nothing was opened."""


def validate_relative(rel: str) -> tuple[str, ...]:
    """Split a ``/``-separated scan-root-relative path; reject anything that could escape."""
    if not rel or rel.startswith("/"):
        raise ContainmentError("path must be non-empty and relative")
    parts = tuple(rel.split("/"))
    for part in parts:
        if part in ("", ".", "..") or "\x00" in part:
            raise ContainmentError("path contains an unsafe component")
        if sys.platform == "win32" and any(ch in part for ch in '\\:*?"<>|'):
            raise ContainmentError("path contains a character that is invalid on Windows")
    return parts


_POSIX_DIR_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_DIRECTORY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_CLOEXEC", 0)
)
_POSIX_FILE_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)


def _posix_supported() -> bool:
    return (
        hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY") and os.open in os.supports_dir_fd
    )


def _open_posix(root: str, parts: tuple[str, ...], hook: Callable[[int], None] | None) -> int:
    cur = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        for index, part in enumerate(parts[:-1]):
            nxt = os.open(part, _POSIX_DIR_FLAGS, dir_fd=cur)
            os.close(cur)
            cur = nxt
            if hook is not None:
                hook(index)
        fd = os.open(parts[-1], _POSIX_FILE_FLAGS, dir_fd=cur)
    finally:
        os.close(cur)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ContainmentError("refused: not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd


if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    class _FileTime(ctypes.Structure):
        _fields_ = (("lo", wintypes.DWORD), ("hi", wintypes.DWORD))

    class _ByHandleInfo(ctypes.Structure):
        _fields_ = (
            ("attributes", wintypes.DWORD),
            ("created", _FileTime),
            ("accessed", _FileTime),
            ("written", _FileTime),
            ("volume", wintypes.DWORD),
            ("size_hi", wintypes.DWORD),
            ("size_lo", wintypes.DWORD),
            ("links", wintypes.DWORD),
            ("index_hi", wintypes.DWORD),
            ("index_lo", wintypes.DWORD),
        )

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.CreateFileW.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    )  # fmt: skip
    _k32.CreateFileW.restype = wintypes.HANDLE
    _k32.GetFinalPathNameByHandleW.argtypes = (
        wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD,
    )  # fmt: skip
    _k32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    _k32.GetFileInformationByHandle.argtypes = (wintypes.HANDLE, ctypes.POINTER(_ByHandleInfo))
    _k32.GetFileInformationByHandle.restype = wintypes.BOOL
    _k32.CloseHandle.argtypes = (wintypes.HANDLE,)
    _k32.CloseHandle.restype = wintypes.BOOL

    _INVALID = ctypes.c_void_p(-1).value
    _SHARE_ALL = 0x7
    _OPEN_EXISTING = 3
    _GENERIC_READ = 0x80000000
    _READ_ATTRIBUTES = 0x80
    _FLAG_BACKUP_SEMANTICS = 0x02000000
    _FLAG_OPEN_REPARSE_POINT = 0x00200000
    _ATTR_DIRECTORY = 0x10
    _ATTR_REPARSE = 0x400

    def _final_path(handle: int) -> str | None:
        buf = ctypes.create_unicode_buffer(32768)
        n = _k32.GetFinalPathNameByHandleW(handle, buf, 32768, 0)
        return buf.value if 0 < n < 32768 else None

    def _create(path: str, access: int, flags: int, share: int = _SHARE_ALL) -> int | None:
        h = _k32.CreateFileW(path, access, share, None, _OPEN_EXISTING, flags, None)
        return None if h is None or h == _INVALID else int(h)

    _k32.GetLongPathNameW.argtypes = (wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD)
    _k32.GetLongPathNameW.restype = wintypes.DWORD

    def _long_form(path: str) -> str:
        """``path`` with 8.3 short names expanded (links and junctions are *not* resolved)."""
        buf = ctypes.create_unicode_buffer(32768)
        n = _k32.GetLongPathNameW(path, buf, 32768)
        return buf.value if 0 < n < 32768 else path

    _LIST_DIRECTORY = 0x1
    _SHARE_READ_WRITE = 0x3  # no FILE_SHARE_DELETE: the directory (and so its ancestors) cannot
    # be renamed, replaced or deleted while the handle is open

    def pin_directory(path: str) -> tuple[int, str]:
        """Open ``path`` as a directory that others cannot rename or delete; verify it.

        Returns ``(handle, final_path)``; the caller closes the handle with :func:`close_handle`.
        Raises :class:`ContainmentError` if the path is not a plain directory reached without any
        link, junction or 8.3 alias (its final path must equal the normalised input).
        """
        h = _create(
            path,
            _LIST_DIRECTORY | _READ_ATTRIBUTES,
            _FLAG_BACKUP_SEMANTICS | _FLAG_OPEN_REPARSE_POINT,
            _SHARE_READ_WRITE,
        )
        if h is None:
            raise ContainmentError("refused: cannot open the directory")
        try:
            info = _ByHandleInfo()
            if not _k32.GetFileInformationByHandle(h, ctypes.byref(info)):
                raise ContainmentError("refused: cannot inspect the directory")
            if info.attributes & _ATTR_REPARSE or not info.attributes & _ATTR_DIRECTORY:
                raise ContainmentError("refused: not a plain directory (link or junction)")
            final = _final_path(h)
            if final is None:
                raise ContainmentError("refused: cannot determine the directory")
            clean = final[4:] if final.startswith("\\\\?\\") else final
            if os.path.normcase(os.path.normpath(clean)) != os.path.normcase(
                os.path.normpath(_long_form(path))
            ):
                raise ContainmentError("refused: a parent directory is a link, junction or alias")
        except BaseException:
            _k32.CloseHandle(h)
            raise
        return h, clean

    def close_handle(handle: int) -> None:
        _k32.CloseHandle(handle)

    def _open_windows(root: str, parts: tuple[str, ...], hook: Callable[[int], None] | None) -> int:
        del hook
        rh = _create(root, _READ_ATTRIBUTES, _FLAG_BACKUP_SEMANTICS)
        if rh is None:
            raise ContainmentError("refused: cannot open the scan root")
        try:
            root_final = _final_path(rh)
        finally:
            _k32.CloseHandle(rh)
        if root_final is None:
            raise ContainmentError("refused: cannot determine the scan root")
        target = root_final.rstrip("\\") + "\\" + "\\".join(parts)
        h = _create(target, _GENERIC_READ, _FLAG_OPEN_REPARSE_POINT)
        if h is None:
            raise ContainmentError("refused: cannot open the file")
        try:
            info = _ByHandleInfo()
            if not _k32.GetFileInformationByHandle(h, ctypes.byref(info)):
                raise ContainmentError("refused: cannot inspect the file")
            if info.attributes & (_ATTR_REPARSE | _ATTR_DIRECTORY):
                raise ContainmentError("refused: link or directory, not a regular file")
            actual = _final_path(h)
            if actual is None or os.path.normcase(actual) != os.path.normcase(target):
                raise ContainmentError("refused: path resolves outside the expected location")
            fd = msvcrt.open_osfhandle(h, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            _k32.CloseHandle(h)
            raise
        return fd


def containment_supported() -> bool:
    """True if :func:`open_contained` can provide its guarantee on this platform."""
    return sys.platform == "win32" or _posix_supported()


def open_contained(
    root: str | os.PathLike[str],
    rel: str,
    *,
    _hook: Callable[[int], None] | None = None,
) -> int:
    """Open ``rel`` (``/``-separated, relative to ``root``) read-only; return a file descriptor.

    The caller owns and must close the descriptor. Raises :class:`ContainmentError` if the path
    is a link, leaves the root, or is not a regular file, and
    :class:`ContainmentUnavailableError` if the platform cannot guarantee containment.
    ``_hook`` exists for race tests only.
    """
    parts = validate_relative(rel)
    if not containment_supported():
        raise ContainmentUnavailableError("containment cannot be guaranteed on this platform")
    root_s = os.fspath(root)
    try:
        if sys.platform == "win32":
            return _open_windows(root_s, parts, _hook)
        else:
            return _open_posix(root_s, parts, _hook)
    except ContainmentError:
        raise
    except OSError as exc:
        raise ContainmentError("refused: path is a link, missing or not accessible") from exc


class FileChangedError(BookishError):
    """A file's size or modification time changed while it was being read."""


def sha256_contained(
    root: str | os.PathLike[str],
    rel: str,
    *,
    max_bytes: int | None = None,
    expected_size: int | None = None,
) -> str:
    """SHA-256 of a contained file, streamed in 64 KiB chunks.

    With ``expected_size`` (what the inventory recorded) at most that many bytes are ever read, so
    a file that grows cannot make the caller read more than it budgeted for (KL-050); growth,
    shrinkage or a changed mtime is then reported as :class:`FileChangedError` from the descriptor's
    ``fstat`` before and after the read. Without it, ``max_bytes`` bounds the read (one byte past
    the limit is read to detect overflow) and size/mtime changes are still detected. A same-size,
    same-mtime rewrite cannot be detected (KL-045).
    """
    fd = open_contained(root, rel)
    digest = hashlib.sha256()
    total = 0
    with os.fdopen(fd, "rb") as fh:
        before = os.fstat(fh.fileno())
        while True:
            if expected_size is not None:
                want = min(_CHUNK, expected_size - total)
            elif max_bytes is not None:
                want = min(_CHUNK, max_bytes - total + 1)
            else:
                want = _CHUNK
            if want <= 0:
                break
            chunk = fh.read(want)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise LimitError("file exceeds the hashing size limit")
            digest.update(chunk)
        after = os.fstat(fh.fileno())
    if (
        (expected_size is not None and (total != expected_size or after.st_size != expected_size))
        or before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
        or total != after.st_size
    ):
        raise FileChangedError("file changed while it was being hashed")
    return digest.hexdigest()


def read_contained(root: str | os.PathLike[str], rel: str, max_bytes: int) -> bytes:
    """Whole contents of a small contained file (config, manifest); never more than ``max_bytes``.

    Raises :class:`LimitError` if the file is larger, :class:`FileChangedError` if it changed while
    being read, and the same containment errors as :func:`open_contained`.
    """
    fd = open_contained(root, rel)
    with os.fdopen(fd, "rb") as fh:
        before = os.fstat(fh.fileno())
        data = fh.read(max_bytes + 1)
        after = os.fstat(fh.fileno())
    if len(data) > max_bytes:
        raise LimitError("file is larger than the allowed size")
    if before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns:
        raise FileChangedError("file changed while it was being read")
    return data
