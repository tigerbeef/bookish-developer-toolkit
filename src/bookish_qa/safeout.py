"""The only module that creates files: exclusive, atomic, no-overwrite output (O-01..O-07).

:func:`write_new_file` writes one new regular file and nothing else. It refuses, rather than
degrades, whenever it cannot guarantee its rules:

* the output name must not exist (a dangling symlink counts as existing): nothing is ever
  overwritten, replaced or appended to; there is no ``--force``;
* the parent directory must already exist and be reached through no symlink, junction, reparse
  point or 8.3 alias (never created, never followed). POSIX: every component is opened with
  ``O_NOFOLLOW`` relative to the previous descriptor, and the file is created relative to the final
  descriptor, so nothing is resolved by path again. Windows: the parent is opened as a directory
  handle without ``FILE_SHARE_DELETE`` (it and its ancestors cannot be renamed or replaced while
  it is held) and its final path must equal the requested path;
* the output must not be inside, or be, any of the caller's "protected" locations (the scanned
  directory, the scanned archive);
* the content is written to a uniquely named temporary file created with ``O_EXCL`` in the same
  directory, flushed and ``fsync``-ed, and then published with a *no-replace* operation
  (``link`` + ``unlink`` on POSIX, ``rename``, which fails if the target exists, on Windows). A
  failure at any step removes the temporary file, so a partial manifest is never left under the
  final name. Where the filesystem cannot do an exclusive publish the write is refused.

Not covered (documented in KL-056): a hostile process that already controls the destination
directory, and filesystems without hard-link support on POSIX (the write is refused there).
"""

from __future__ import annotations

import contextlib
import os
import secrets
import stat
import sys
from collections.abc import Callable, Sequence

from bookish_qa.errors import BookishError
from bookish_qa.safefs import ContainmentError

if sys.platform == "win32":
    from bookish_qa.safefs import close_handle, pin_directory

_WIN_INVALID = frozenset('<>:"|?*\\/')
_WIN_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{d}" for d in "123456789¹²³"}
    | {f"LPT{d}" for d in "123456789¹²³"}
)


class OutputError(BookishError):
    """The output path was refused as unsafe, or the write failed. Maps to exit code 3."""


def _check_name(name: str) -> None:
    if (
        not name
        or name in (".", "..")
        or "\x00" in name
        or len(name.encode("utf-8", "replace")) > 255
    ):
        raise OutputError("refused: the output file name is empty, reserved or too long")
    if any(ord(c) < 32 for c in name):
        raise OutputError("refused: the output file name contains control characters")
    if sys.platform == "win32":
        stem = name.split(".", 1)[0].rstrip(" ").upper()
        if (
            any(c in _WIN_INVALID for c in name)
            or stem in _WIN_RESERVED
            or name.endswith((" ", "."))
        ):
            raise OutputError("refused: the output file name is not valid on Windows")


def _inside(path: str, folder: str) -> bool:
    a = os.path.normcase(os.path.realpath(path))
    b = os.path.normcase(os.path.realpath(folder))
    try:
        return os.path.commonpath([a, b]) == b
    except ValueError:  # different drives
        return False


def _check_protected(parent: str, final: str, protected: Sequence[str]) -> None:
    for item in protected:
        try:
            if os.path.isdir(item):
                if _inside(parent, item):
                    raise OutputError(
                        "refused: the output location is inside the scanned directory"
                    )
            elif os.path.exists(item) and os.path.normcase(
                os.path.realpath(final)
            ) == os.path.normcase(os.path.realpath(item)):
                raise OutputError("refused: the output path is the scanned input")
        except OSError:
            raise OutputError("refused: cannot compare the output with the scanned input") from None


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if n <= 0:
            raise OSError("short write")
        view = view[n:]


def write_new_file(
    output: str,
    data: bytes,
    *,
    protected: Sequence[str] = (),
    _hook: Callable[[], None] | None = None,
) -> None:
    """Create ``output`` containing ``data``; raise :class:`OutputError` instead of overwriting.

    ``protected`` lists the scanned directory and/or archive: the output may be neither inside a
    protected directory nor the same file as a protected archive. ``_hook`` runs after the temporary
    file is complete and before it is published (tests only).
    """
    _check_name(os.path.split(output)[1])  # as typed: abspath() would hide a trailing dot or space
    final_abs = os.path.abspath(output)
    parent, name = os.path.split(final_abs)
    _check_name(name)
    if os.path.lexists(final_abs):
        raise OutputError("refused: the output path already exists (nothing is overwritten)")
    _check_protected(parent, final_abs, protected)
    tmp_name = f".bq-{secrets.token_hex(8)}.tmp"
    if sys.platform == "win32":
        _write_windows(parent, name, tmp_name, data, _hook)
    else:
        _write_posix(parent, name, tmp_name, data, _hook)


def _write_posix(
    parent: str, name: str, tmp_name: str, data: bytes, hook: Callable[[], None] | None
) -> None:
    if not (
        hasattr(os, "O_NOFOLLOW")
        and hasattr(os, "O_DIRECTORY")
        and os.open in os.supports_dir_fd
        and os.link in os.supports_dir_fd
        and os.unlink in os.supports_dir_fd
    ):
        raise OutputError("refused: safe output is not supported on this platform")
    dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    )
    cur = -1
    tmp_created = False
    try:
        try:
            cur = os.open(os.sep, dir_flags)
            for part in [p for p in parent.split(os.sep) if p]:
                nxt = os.open(part, dir_flags, dir_fd=cur)
                os.close(cur)
                cur = nxt
        except FileNotFoundError:
            raise OutputError(
                "refused: the output directory does not exist (it is never created)"
            ) from None
        except OSError:
            raise OutputError(
                "refused: a parent of the output path is a symbolic link or not a directory"
            ) from None
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(tmp_name, flags, 0o644, dir_fd=cur)
        except OSError:
            raise OutputError("cannot create the output file in that directory") from None
        tmp_created = True
        try:
            _write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        if hook is not None:
            hook()
        kwargs: dict[str, bool] = (
            {"follow_symlinks": False} if os.link in os.supports_follow_symlinks else {}
        )
        try:
            os.link(tmp_name, name, src_dir_fd=cur, dst_dir_fd=cur, **kwargs)
        except FileExistsError:
            raise OutputError(
                "refused: the output path already exists (nothing is overwritten)"
            ) from None
        except OSError:
            raise OutputError(
                "refused: this filesystem cannot publish exclusively (hard links unsupported)"
            ) from None
        with contextlib.suppress(OSError):  # directory durability is best effort
            os.fsync(cur)
    except OutputError:
        raise
    except OSError:
        raise OutputError("cannot write the output file") from None
    finally:
        if cur != -1:
            if tmp_created:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_name, dir_fd=cur)
            os.close(cur)


if sys.platform == "win32":

    def _write_windows(
        parent: str, name: str, tmp_name: str, data: bytes, hook: Callable[[], None] | None
    ) -> None:
        if not os.path.isdir(parent):
            raise OutputError("refused: the output directory does not exist (it is never created)")
        try:
            handle, final_parent = pin_directory(parent)
        except ContainmentError:
            raise OutputError(
                "refused: the output directory is a link, junction or alias, or cannot be opened"
            ) from None
        tmp_path = final_parent.rstrip("\\") + "\\" + tmp_name
        final_path = final_parent.rstrip("\\") + "\\" + name
        tmp_created = False
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            try:
                fd = os.open(tmp_path, flags, stat.S_IREAD | stat.S_IWRITE)
            except OSError:
                raise OutputError("cannot create the output file in that directory") from None
            tmp_created = True
            try:
                _write_all(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            if hook is not None:
                hook()
            try:
                os.rename(tmp_path, final_path)  # fails if final_path exists on Windows
            except FileExistsError:
                raise OutputError(
                    "refused: the output path already exists (nothing is overwritten)"
                ) from None
            except OSError:
                raise OutputError("cannot publish the output file") from None
            tmp_created = False
        except OutputError:
            raise
        except OSError:
            raise OutputError("cannot write the output file") from None
        finally:
            if tmp_created:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_path)
            close_handle(handle)
