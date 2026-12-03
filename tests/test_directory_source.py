from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bookish_qa.errors import InputError, LimitError
from bookish_qa.models import EntryKind
from bookish_qa.sources import DirSource
from bookish_qa.sources.directory import _PROBE_FLAGS, describe_error

from .conftest import make_symlink, make_tree


def _kinds(inv: Any) -> dict[str, EntryKind]:
    return {e.path: e.kind for e in inv.entries}


def test_lists_sorted_relative_posix_paths(tmp_path: Path) -> None:
    make_tree(tmp_path, {"b.txt": b"bb", "a/inner.txt": b"x", "a/deep/": None, "empty.txt": b""})
    inv = DirSource(tmp_path).inventory()
    assert [e.path for e in inv.entries] == ["a", "a/deep", "a/inner.txt", "b.txt", "empty.txt"]
    assert _kinds(inv)["a/deep"] is EntryKind.DIRECTORY
    sizes = {e.path: e.size for e in inv.entries if e.kind is EntryKind.FILE}
    assert sizes == {"a/inner.txt": 1, "b.txt": 2, "empty.txt": 0}
    assert inv.root_name == tmp_path.name
    assert inv.source_kind == "directory"


def test_empty_root(tmp_path: Path) -> None:
    assert DirSource(tmp_path).inventory().entries == ()


def test_missing_root_error_has_no_absolute_path(tmp_path: Path) -> None:
    missing = tmp_path / "nope"
    with pytest.raises(InputError, match="cannot access scan path: does not exist") as exc:
        DirSource(missing)
    assert str(tmp_path) not in str(exc.value)


def test_file_root_rejected(tmp_path: Path) -> None:
    f = tmp_path / "f.txt"
    f.write_bytes(b"x")
    with pytest.raises(InputError, match="not a directory"):
        DirSource(f)


def test_inventory_is_deterministic_regardless_of_creation_order(tmp_path: Path) -> None:
    names = ["z.txt", "a.txt", "m/q.txt", "m/b.txt", "k/"]
    one, two = tmp_path / "one", tmp_path / "two"
    make_tree(one, {n: (None if n.endswith("/") else b"1") for n in names})
    make_tree(two, {n: (None if n.endswith("/") else b"1") for n in reversed(names)})
    assert DirSource(one).inventory().entries == DirSource(two).inventory().entries
    assert DirSource(one).inventory() == DirSource(one).inventory()


# -- link handling ----------------------------------------------------------------------------


def test_child_file_symlink_not_followed(tmp_path: Path) -> None:
    root, outside = tmp_path / "root", tmp_path / "outside.txt"
    root.mkdir()
    outside.write_bytes(b"secret outside")
    make_symlink(root / "link.txt", outside)
    inv = DirSource(root).inventory()
    (entry,) = inv.entries
    assert entry.kind is EntryKind.SYMLINK
    assert entry.size is None
    assert entry.error is None


def test_child_dir_symlink_outside_root_not_descended(tmp_path: Path) -> None:
    root, outside = tmp_path / "root", tmp_path / "outside"
    make_tree(root, {"keep.txt": b"k"})
    make_tree(outside, {"leak.txt": b"should never be listed", "sub/more.txt": b"x"})
    make_symlink(root / "escape", outside, directory=True)
    inv = DirSource(root).inventory()
    assert _kinds(inv) == {"escape": EntryKind.SYMLINK, "keep.txt": EntryKind.FILE}


def test_symlink_loop_terminates(tmp_path: Path) -> None:
    root = tmp_path / "root"
    make_tree(root, {"a/f.txt": b"x"})
    make_symlink(root / "a" / "loop", root, directory=True)
    inv = DirSource(root).inventory()
    assert _kinds(inv) == {
        "a": EntryKind.DIRECTORY,
        "a/f.txt": EntryKind.FILE,
        "a/loop": EntryKind.SYMLINK,
    }


def test_dangling_symlink_is_recorded_without_error(tmp_path: Path) -> None:
    make_symlink(tmp_path / "dangling", tmp_path / "does-not-exist")
    (entry,) = DirSource(tmp_path).inventory().entries
    assert (entry.kind, entry.error) == (EntryKind.SYMLINK, None)


def test_root_symlink_is_resolved_once(tmp_path: Path) -> None:
    real = tmp_path / "real-dir"
    make_tree(real, {"x.txt": b"x"})
    link = tmp_path / "via-link"
    make_symlink(link, real, directory=True)
    inv = DirSource(link).inventory()
    assert inv.root_name == "real-dir"
    assert [e.path for e in inv.entries] == ["x.txt"]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows junctions only")
def test_windows_junction_not_followed(tmp_path: Path) -> None:
    root, outside = tmp_path / "root", tmp_path / "outside"
    make_tree(root, {"keep.txt": b"k"})
    make_tree(outside, {"leak.txt": b"x"})
    junction = root / "junction"
    result = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction), str(outside)],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        pytest.skip(f"could not create junction: {result.stderr.strip()}")
    try:
        inv = DirSource(root).inventory()
        assert _kinds(inv) == {"junction": EntryKind.SYMLINK, "keep.txt": EntryKind.FILE}
    finally:
        os.rmdir(junction)  # removes the junction only, never the target
    assert (outside / "leak.txt").exists()


# -- errors, vanishing entries and mid-scan changes --------------------------------------------


def test_unreadable_file_recorded_not_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_tree(tmp_path, {"ok.txt": b"ok", "locked.txt": b"x"})
    real_open = os.open

    def fake_open(path: Any, flags: int, *a: Any, **k: Any) -> int:
        if str(path).endswith("locked.txt"):
            raise PermissionError(13, "Permission denied", str(path))
        return real_open(path, flags, *a, **k)

    monkeypatch.setattr(os, "open", fake_open)
    errors = {e.path: e.error for e in DirSource(tmp_path).inventory().entries}
    assert errors == {"locked.txt": "permission denied", "ok.txt": None}


def test_file_vanishing_before_probe(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_tree(tmp_path, {"gone.txt": b"x"})

    def fake_open(path: Any, flags: int, *a: Any, **k: Any) -> int:  # noqa: ARG001
        raise FileNotFoundError(2, "No such file", str(path))

    monkeypatch.setattr(os, "open", fake_open)
    (entry,) = DirSource(tmp_path).inventory().entries
    assert entry.error == "disappeared during scan"
    assert str(tmp_path) not in (entry.error or "")


def test_entry_vanishing_before_stat(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_tree(tmp_path, {"a.txt": b"x"})
    real_scandir = os.scandir

    class Vanishing:
        def __init__(self, inner: os.DirEntry[str]) -> None:
            self.name, self.path = inner.name, inner.path

        def stat(self, *, follow_symlinks: bool = True) -> Any:  # noqa: ARG002
            raise FileNotFoundError(2, "No such file")

    class Wrapper:
        def __init__(self, path: Any) -> None:
            self._it = real_scandir(path)

        def __enter__(self) -> list[Vanishing]:
            return [Vanishing(e) for e in self._it]

        def __exit__(self, *exc: object) -> None:
            self._it.close()

    monkeypatch.setattr(os, "scandir", Wrapper)
    (entry,) = DirSource(tmp_path).inventory().entries
    assert (entry.kind, entry.error) == (EntryKind.OTHER, "disappeared during scan")


def test_unreadable_subdirectory_does_not_stop_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_tree(tmp_path, {"locked/inner.txt": b"x", "open/file.txt": b"y"})
    real_scandir = os.scandir

    def fake_scandir(path: Any = ".") -> Any:
        if str(path).endswith("locked"):
            raise PermissionError(13, "Permission denied", str(path))
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", fake_scandir)
    entries = {e.path: e for e in DirSource(tmp_path).inventory().entries}
    assert entries["locked"].error == "permission denied"
    assert "locked/inner.txt" not in entries
    assert entries["open/file.txt"].error is None


@pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="POSIX permission semantics, non-root only",
)
def test_real_permission_denied_directory(tmp_path: Path) -> None:
    make_tree(tmp_path, {"locked/inner.txt": b"x"})
    (tmp_path / "locked").chmod(0o000)
    try:
        entries = {e.path: e for e in DirSource(tmp_path).inventory().entries}
    finally:
        (tmp_path / "locked").chmod(0o755)
    assert entries["locked"].error == "permission denied"


def test_file_changing_type_between_stat_and_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_tree(tmp_path, {"f.txt": b"x"})
    dir_stat = os.stat(tmp_path)
    monkeypatch.setattr(os, "fstat", lambda _fd: dir_stat)
    (entry,) = DirSource(tmp_path).inventory().entries
    assert entry.error == "changed during scan (no longer a regular file)"


def test_file_changing_size_between_stat_and_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_tree(tmp_path, {"f.txt": b"x"})
    real_fstat = os.fstat

    def fake_fstat(fd: int) -> Any:
        real = real_fstat(fd)
        return SimpleNamespace(st_mode=real.st_mode, st_size=real.st_size + 5)

    monkeypatch.setattr(os, "fstat", fake_fstat)
    (entry,) = DirSource(tmp_path).inventory().entries
    assert entry.error == "changed during scan (size differs)"


def test_fstat_failure_is_recorded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_tree(tmp_path, {"f.txt": b"x"})

    def boom(_fd: int) -> Any:
        raise OSError(5, "Input/output error")

    with monkeypatch.context() as mp:  # scoped: pytest itself calls os.fstat elsewhere
        mp.setattr(os, "fstat", boom)
        (entry,) = DirSource(tmp_path).inventory().entries
    assert entry.error == "Input/output error"


def test_directory_replaced_before_descent(tmp_path: Path) -> None:
    make_tree(tmp_path, {"d/": None})
    assert DirSource._directory_problem(str(tmp_path / "d")) is None
    assert DirSource._directory_problem(str(tmp_path / "gone")) == "disappeared during scan"
    file_path = tmp_path / "f"
    file_path.write_bytes(b"x")
    assert "no longer a directory" in str(DirSource._directory_problem(str(file_path)))
    link = tmp_path / "lnk"
    make_symlink(link, tmp_path / "d", directory=True)
    assert "no longer a directory" in str(DirSource._directory_problem(str(link)))


def test_directory_swapped_for_link_during_scan_is_not_descended(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root, outside = tmp_path / "root", tmp_path / "outside"
    make_tree(root, {"d/inside.txt": b"x"})
    make_tree(outside, {"leak.txt": b"x"})
    make_symlink(tmp_path / "swap", outside, directory=True)
    real_lstat = os.lstat

    def fake_lstat(path: Any, *a: Any, **k: Any) -> Any:
        if str(path).endswith(os.path.join("root", "d")):
            return real_lstat(tmp_path / "swap")  # now looks like a link
        return real_lstat(path, *a, **k)

    monkeypatch.setattr(os, "lstat", fake_lstat)
    entries = {e.path: e for e in DirSource(root).inventory().entries}
    assert entries["d"].error == "changed during scan (no longer a directory)"
    assert "d/inside.txt" not in entries
    assert not any("leak" in p for p in entries)


# -- limits ---------------------------------------------------------------------------------------


def test_entry_limit(tmp_path: Path) -> None:
    make_tree(tmp_path, {f"f{i}.txt": b"x" for i in range(5)})
    with pytest.raises(LimitError, match="entry limit exceeded"):
        DirSource(tmp_path, max_entries=4).inventory()
    assert len(DirSource(tmp_path, max_entries=5).inventory().entries) == 5


def test_depth_limit_marks_directory_not_inspected(tmp_path: Path) -> None:
    make_tree(tmp_path, {"a/b/c/f.txt": b"x"})
    entries = {e.path: e for e in DirSource(tmp_path, max_depth=1).inventory().entries}
    assert entries["a/b"].error == "maximum directory depth exceeded; not inspected"
    assert "a/b/c" not in entries


# -- misc -----------------------------------------------------------------------------------------


def test_probe_flags_are_read_only() -> None:
    write = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
    assert _PROBE_FLAGS & write == 0


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (FileNotFoundError(2, "x"), "disappeared during scan"),
        (PermissionError(13, "x"), "permission denied"),
        (NotADirectoryError(20, "x"), "changed during scan (no longer a directory)"),
        (OSError(5, "Input/output error"), "Input/output error"),
        (OSError(), "OSError"),
        (ValueError("secret/path"), "ValueError"),
    ],
)
def test_describe_error_never_leaks_details(exc: BaseException, expected: str) -> None:
    assert describe_error(exc) == expected


@pytest.mark.skipif(
    sys.platform == "win32", reason="control characters are invalid in Windows names"
)
def test_hostile_filenames_are_listed_verbatim(tmp_path: Path) -> None:
    weird = "evil\x1b[31m\nname.txt"
    (tmp_path / weird).write_bytes(b"x")
    assert [e.path for e in DirSource(tmp_path).inventory().entries] == [weird]


def test_unicode_names(tmp_path: Path) -> None:
    make_tree(tmp_path, {"café/ünï.txt": b"x"})
    assert [e.path for e in DirSource(tmp_path).inventory().entries] == ["café", "café/ünï.txt"]


def test_unreadable_scan_root_is_an_input_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_scandir(path: Any = ".") -> Any:
        raise PermissionError(13, "Permission denied", str(path))

    source = DirSource(tmp_path)
    monkeypatch.setattr(os, "scandir", fake_scandir)
    with pytest.raises(InputError, match="cannot read scan root: permission denied") as exc:
        source.inventory()
    assert str(tmp_path) not in str(exc.value)


def test_special_files_are_recorded_without_opening_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_tree(tmp_path, {"pipe": b"x"})
    real_scandir = os.scandir
    opened: list[str] = []

    class FifoEntry:
        def __init__(self, inner: os.DirEntry[str]) -> None:
            self.name, self.path = inner.name, inner.path

        def stat(self, *, follow_symlinks: bool = True) -> Any:  # noqa: ARG002
            return SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_size=0)

    class Wrapper:
        def __init__(self, path: Any) -> None:
            self._it = real_scandir(path)

        def __enter__(self) -> list[FifoEntry]:
            return [FifoEntry(e) for e in self._it]

        def __exit__(self, *exc: object) -> None:
            self._it.close()

    real_open = os.open

    def recording_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        opened.append(str(path))
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "scandir", Wrapper)
    monkeypatch.setattr(os, "open", recording_open)
    (entry,) = DirSource(tmp_path).inventory().entries
    assert (entry.kind, entry.error) == (EntryKind.OTHER, None)
    assert opened == []  # a FIFO must never be opened (it could block forever)


def test_inaccessible_root_reports_reason_without_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def deny(path: Any, *_a: Any, **_k: Any) -> Any:
        raise PermissionError(13, "Permission denied", str(path))

    with monkeypatch.context() as mp:
        mp.setattr(os, "stat", deny)
        with pytest.raises(InputError, match="cannot access scan path: permission denied") as exc:
            DirSource(tmp_path)
    assert str(tmp_path) not in str(exc.value)


@pytest.mark.parametrize("attr", [0x400, 0x1000, 0x40000, 0x400000])
def test_placeholder_like_files_are_never_opened(
    attr: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cloud/offline/other reparse-point files must not be opened (could trigger a download)."""
    from bookish_qa.sources import directory as d

    def boom(*_a: Any, **_k: Any) -> None:
        raise AssertionError("probe must not run")

    monkeypatch.setattr(d, "_probe_file", boom)
    st = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=7, st_file_attributes=attr)
    child = SimpleNamespace(stat=lambda **_k: st, path="x")
    entry, descend = d.DirSource._classify(child, "x")  # type: ignore[arg-type]
    assert (entry.kind, entry.size, entry.error, descend) == (EntryKind.FILE, 7, None, False)


def test_posix_symlink_mode_is_classified_as_a_link_without_windows_attributes() -> None:
    """``S_ISLNK`` must classify a link on its own (Windows links also carry reparse attributes,
    which would otherwise mask its removal when the suite runs on Windows)."""
    from bookish_qa.sources.directory import _is_link

    link = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_file_attributes=0)
    regular = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_file_attributes=0)
    assert _is_link(link)  # type: ignore[arg-type]
    assert not _is_link(regular)  # type: ignore[arg-type]
