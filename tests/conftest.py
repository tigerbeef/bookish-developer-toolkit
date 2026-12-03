"""Shared test helpers: tree builders, symlink helper, snapshots and a strict write/read guard."""

from __future__ import annotations

import builtins
import contextlib
import hashlib
import os
import stat
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest

_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
_MUTATORS = (
    "remove", "unlink", "rmdir", "mkdir", "makedirs", "rename", "replace", "renames",
    "chmod", "utime", "symlink", "link", "truncate", "write", "read",
)  # fmt: skip


def make_tree(root: Path, files: Mapping[str, bytes | None]) -> None:
    """Create files (bytes) and directories (``None`` value, path should end with ``/``)."""
    for rel, content in files.items():
        target = root / rel
        if content is None:
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)


_CREATED_LINKS: list[Path] = []


def make_symlink(link: Path, target: Path, *, directory: bool = False) -> None:
    try:
        link.symlink_to(target, target_is_directory=directory)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks unavailable on this system: {exc}")
    _CREATED_LINKS.append(link)


@pytest.fixture(autouse=True)
def _remove_created_symlinks() -> Iterator[None]:
    """Remove symlinks we created so pytest's tmp-dir cleanup never trips on them (Windows)."""
    yield
    while _CREATED_LINKS:
        link = _CREATED_LINKS.pop()
        for remove in (link.unlink, link.rmdir):
            try:
                remove()
            except OSError:
                continue
            break


def snapshot(root: Path) -> dict[str, tuple[str, int, int, int, str]]:
    """Deep, content-aware fingerprint of a tree (never follows links)."""
    snap: dict[str, tuple[str, int, int, int, str]] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in [*dirnames, *filenames]:
            path = Path(dirpath) / name
            st = path.lstat()
            digest = ""
            if stat.S_ISREG(st.st_mode):
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
            kind = "link" if stat.S_ISLNK(st.st_mode) else stat.filemode(st.st_mode)[0]
            snap[str(path.relative_to(root))] = (
                kind,
                st.st_size,
                st.st_mtime_ns,
                st.st_mode,
                digest,
            )
    return snap


def _raiser(name: str) -> Callable[..., Any]:
    def blocked(*_args: object, **_kwargs: object) -> Any:
        raise AssertionError(f"forbidden filesystem call during scan: os.{name}")

    return blocked


@contextlib.contextmanager
def read_only_guard() -> Iterator[None]:
    """Fail on any write-capable open, any mutating os call, any content read, any ``open()``."""
    with pytest.MonkeyPatch.context() as mp:
        real_open = os.open

        def guarded_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if flags & _WRITE_FLAGS:
                raise AssertionError(f"write-capable os.open during scan: flags={flags:#x}")
            return real_open(path, flags, *args, **kwargs)

        mp.setattr(os, "open", guarded_open)
        mp.setattr(builtins, "open", _raiser("builtins.open"))
        for name in _MUTATORS:
            if hasattr(os, name):
                mp.setattr(os, name, _raiser(name))
        yield
