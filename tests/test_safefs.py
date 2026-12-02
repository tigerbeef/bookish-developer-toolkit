"""Contained file access (KL-015): links and swaps must be refused, never followed."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
from pathlib import Path

import pytest

from bookish_qa import safefs
from bookish_qa.errors import LimitError
from bookish_qa.safefs import (
    ContainmentError,
    ContainmentUnavailableError,
    containment_supported,
    open_contained,
    sha256_contained,
    validate_relative,
)

from .conftest import make_symlink, make_tree

pytestmark = pytest.mark.skipif(
    not containment_supported(), reason="containment unsupported on this platform"
)


def read_fd(fd: int) -> bytes:
    with os.fdopen(fd, "rb") as fh:
        return fh.read()


def make_junction(link: Path, target: Path) -> None:
    result = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],  # noqa: S607
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        pytest.skip(f"could not create junction: {result.stderr.strip()}")


@pytest.mark.parametrize(
    "rel", ["", "/abs", "../x", "a/../b", "a//b", "./a", "a/./b", "a/", "a\x00b"]
)
def test_unsafe_relative_paths_rejected(rel: str) -> None:
    with pytest.raises(ContainmentError):
        validate_relative(rel)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only path syntax")
@pytest.mark.parametrize("rel", ["C:evil", "a\\b", "a:stream", "a*b", "con|x"])
def test_windows_invalid_components_rejected(rel: str) -> None:
    with pytest.raises(ContainmentError):
        validate_relative(rel)


def test_regular_nested_file_is_readable(tmp_path: Path) -> None:
    make_tree(tmp_path, {"a/b/c.txt": b"payload", "sp ace/ünï.txt": b"u"})
    assert read_fd(open_contained(tmp_path, "a/b/c.txt")) == b"payload"
    assert read_fd(open_contained(tmp_path, "sp ace/ünï.txt")) == b"u"


def test_sha256_matches_hashlib_and_enforces_limit(tmp_path: Path) -> None:
    data = os.urandom(300_000)
    make_tree(tmp_path, {"big.bin": data})
    assert sha256_contained(tmp_path, "big.bin") == hashlib.sha256(data).hexdigest()
    with pytest.raises(LimitError):
        sha256_contained(tmp_path, "big.bin", max_bytes=1000)


def test_root_given_as_a_link_is_resolved_once(tmp_path: Path) -> None:
    real = tmp_path / "real"
    make_tree(real, {"f.txt": b"ok"})
    link = tmp_path / "via"
    make_symlink(link, real, directory=True)
    assert read_fd(open_contained(link, "f.txt")) == b"ok"


def test_missing_file_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ContainmentError):
        open_contained(tmp_path, "nope.txt")


def test_directory_target_is_refused(tmp_path: Path) -> None:
    make_tree(tmp_path, {"d/": None})
    with pytest.raises(ContainmentError):
        open_contained(tmp_path, "d")


def test_final_component_symlink_is_refused_and_never_read(tmp_path: Path) -> None:
    root, outside = tmp_path / "root", tmp_path / "outside"
    make_tree(root, {"keep": b"k"})
    make_tree(outside, {"secret.txt": b"TOPSECRET"})
    make_symlink(root / "link.txt", outside / "secret.txt")
    with pytest.raises(ContainmentError):
        open_contained(root, "link.txt")


def test_middle_component_symlink_is_refused(tmp_path: Path) -> None:
    root, outside = tmp_path / "root", tmp_path / "outside"
    make_tree(root, {"keep": b"k"})
    make_tree(outside, {"secret.txt": b"TOPSECRET"})
    make_symlink(root / "dirlink", outside, directory=True)
    with pytest.raises(ContainmentError):
        open_contained(root, "dirlink/secret.txt")
    with pytest.raises(ContainmentError):
        sha256_contained(root, "dirlink/secret.txt")


def test_symlink_inside_root_to_inside_root_is_also_refused(tmp_path: Path) -> None:
    """Policy: links are never followed, even harmless ones, so results stay unambiguous."""
    make_tree(tmp_path, {"real/f.txt": b"x"})
    make_symlink(tmp_path / "alias", tmp_path / "real", directory=True)
    with pytest.raises(ContainmentError):
        open_contained(tmp_path, "alias/f.txt")


@pytest.mark.skipif(sys.platform != "win32", reason="Windows junctions only")
def test_windows_junction_middle_component_is_refused(tmp_path: Path) -> None:
    root, outside = tmp_path / "root", tmp_path / "outside"
    make_tree(root, {"keep": b"k"})
    make_tree(outside, {"secret.txt": b"TOPSECRET"})
    junction = root / "junction"
    make_junction(junction, outside)
    try:
        with pytest.raises(ContainmentError):
            open_contained(root, "junction/secret.txt")
    finally:
        os.rmdir(junction)
    assert (outside / "secret.txt").read_bytes() == b"TOPSECRET"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX descriptor-relative walk")
def test_posix_directory_swapped_for_symlink_mid_walk_cannot_redirect(tmp_path: Path) -> None:
    """The race behind KL-015: replace a directory with a link after it was opened."""
    root, outside = tmp_path / "root", tmp_path / "outside"
    make_tree(root, {"a/b/f.txt": b"INSIDE"})
    make_tree(outside, {"b/f.txt": b"OUTSIDE"})

    def swap(index: int) -> None:
        if index == 0:  # 'a' is open; replace it on disk with a link to the outside tree
            os.rename(root / "a", root / "a.moved")
            os.symlink(outside, root / "a")

    fd = open_contained(root, "a/b/f.txt", _hook=swap)
    assert read_fd(fd) == b"INSIDE"  # the walk stayed on the descriptors it already held


@pytest.mark.skipif(sys.platform != "win32", reason="Windows handle verification")
def test_windows_post_open_verification_detects_redirection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the opened handle resolves anywhere other than the expected path, refuse."""
    make_tree(tmp_path, {"f.txt": b"x"})
    real = getattr(safefs, "_final_path")  # noqa: B009 - Windows-only symbol
    calls = {"n": 0}

    def fake(handle: int) -> str | None:
        calls["n"] += 1
        found = real(handle)
        return found if calls["n"] == 1 else r"\\?\C:\somewhere\else\f.txt"  # 2nd call: the file

    monkeypatch.setattr(safefs, "_final_path", fake)
    with pytest.raises(ContainmentError, match="outside"):
        open_contained(tmp_path, "f.txt")


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs unavailable")
def test_fifo_is_refused_without_blocking(tmp_path: Path) -> None:
    getattr(os, "mkfifo")(tmp_path / "pipe")  # noqa: B009
    with pytest.raises(ContainmentError):
        open_contained(tmp_path, "pipe")


def test_unsupported_platform_fails_safely_without_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_tree(tmp_path, {"f.txt": b"x"})
    monkeypatch.setattr(safefs, "containment_supported", lambda: False)

    def no_open(*_a: object, **_k: object) -> None:
        raise AssertionError("must not fall back to an uncontained open")

    monkeypatch.setattr("builtins.open", no_open)
    with pytest.raises(ContainmentUnavailableError):
        open_contained(tmp_path, "f.txt")
    with pytest.raises(ContainmentUnavailableError):
        sha256_contained(tmp_path, "f.txt")


def test_no_descriptor_leak_on_refusals(tmp_path: Path) -> None:
    make_tree(tmp_path, {"d/": None})
    opened_before = _count_fds()
    for _ in range(100):
        with pytest.raises(ContainmentError):
            open_contained(tmp_path, "d")
        with pytest.raises(ContainmentError):
            open_contained(tmp_path, "missing")
    assert _count_fds() <= opened_before + 1


def _count_fds() -> int:
    path = "/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"
    # Windows has no cheap portable probe; there the loop would exhaust handles instead.
    return len(os.listdir(path)) if os.path.isdir(path) else 0
