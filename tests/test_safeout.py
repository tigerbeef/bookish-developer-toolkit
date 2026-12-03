"""M4: exclusive, atomic, no-overwrite output (threat model O-01..O-07)."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from bookish_qa import safeout
from bookish_qa.safeout import OutputError, write_new_file

from .conftest import make_symlink

WINDOWS = sys.platform == "win32"


def listing(folder: Path) -> list[str]:
    return sorted(p.name for p in folder.iterdir())


def make_junction(link: Path, target: Path) -> None:
    if not WINDOWS:
        pytest.skip("junctions are a Windows feature")
    done = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],  # noqa: S607
        capture_output=True,
        check=False,
    )
    if done.returncode != 0:
        pytest.skip("cannot create a junction here")


# -- the happy path ------------------------------------------------------------------------------


def test_writes_exact_bytes_and_leaves_no_temporary_file(tmp_path: Path) -> None:
    data = b"abc" * 100_000
    write_new_file(str(tmp_path / "out.json"), data)
    assert (tmp_path / "out.json").read_bytes() == data
    assert listing(tmp_path) == ["out.json"]
    assert stat.S_ISREG((tmp_path / "out.json").lstat().st_mode)


@pytest.mark.skipif(WINDOWS, reason="POSIX permission bits")
def test_output_is_not_group_or_world_writable(tmp_path: Path) -> None:
    write_new_file(str(tmp_path / "out.json"), b"x")
    assert (tmp_path / "out.json").stat().st_mode & 0o022 == 0


def test_relative_output_path_resolves_against_the_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    write_new_file("rel.json", b"x")
    assert (tmp_path / "rel.json").read_bytes() == b"x"


# -- never overwrite (O-02) -------------------------------------------------------------------------


def test_existing_file_is_never_overwritten(tmp_path: Path) -> None:
    target = tmp_path / "out.json"
    target.write_bytes(b"precious")
    with pytest.raises(OutputError, match="already exists"):
        write_new_file(str(target), b"new")
    assert target.read_bytes() == b"precious"
    assert listing(tmp_path) == ["out.json"]


def test_existing_directory_is_refused(tmp_path: Path) -> None:
    (tmp_path / "d").mkdir()
    with pytest.raises(OutputError, match="already exists"):
        write_new_file(str(tmp_path / "d"), b"x")


def test_existing_symlink_is_refused_even_if_dangling(tmp_path: Path) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_bytes(b"keep")
    make_symlink(tmp_path / "link.json", secret)
    with pytest.raises(OutputError, match="already exists"):
        write_new_file(str(tmp_path / "link.json"), b"overwrite")
    assert secret.read_bytes() == b"keep"
    make_symlink(tmp_path / "dangling.json", tmp_path / "nowhere")
    with pytest.raises(OutputError, match="already exists"):
        write_new_file(str(tmp_path / "dangling.json"), b"x")
    assert not (tmp_path / "nowhere").exists()


def test_second_write_to_the_same_path_is_refused(tmp_path: Path) -> None:
    write_new_file(str(tmp_path / "m.json"), b"1")
    with pytest.raises(OutputError):
        write_new_file(str(tmp_path / "m.json"), b"2")
    assert (tmp_path / "m.json").read_bytes() == b"1"


# -- parent directory rules (O-05) -----------------------------------------------------------------


def test_missing_parent_is_never_created(tmp_path: Path) -> None:
    with pytest.raises(OutputError, match="does not exist"):
        write_new_file(str(tmp_path / "a" / "b" / "m.json"), b"x")
    assert listing(tmp_path) == []


def test_parent_that_is_a_file_is_refused(tmp_path: Path) -> None:
    (tmp_path / "f").write_bytes(b"x")
    with pytest.raises(OutputError):
        write_new_file(str(tmp_path / "f" / "m.json"), b"x")


def test_symlinked_parent_directory_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    make_symlink(tmp_path / "link", real, directory=True)
    with pytest.raises(OutputError, match="link"):
        write_new_file(str(tmp_path / "link" / "m.json"), b"x")
    assert listing(real) == []


def test_symlinked_ancestor_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "real"
    (real / "sub").mkdir(parents=True)
    make_symlink(tmp_path / "link", real, directory=True)
    with pytest.raises(OutputError):
        write_new_file(str(tmp_path / "link" / "sub" / "m.json"), b"x")
    assert listing(real / "sub") == []


@pytest.mark.skipif(not WINDOWS, reason="Windows junctions")
def test_junction_parent_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    make_junction(tmp_path / "junc", real)
    try:
        with pytest.raises(OutputError):
            write_new_file(str(tmp_path / "junc" / "m.json"), b"x")
        assert listing(real) == []
    finally:
        os.rmdir(tmp_path / "junc")


# -- never inside / over the scanned source (O-03, O-04) -------------------------------------------


def test_output_inside_the_scanned_directory_is_refused(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "sub").mkdir(parents=True)
    for out in (src / "m.json", src / "sub" / "m.json"):
        with pytest.raises(OutputError, match="inside the scanned"):
            write_new_file(str(out), b"x", protected=[str(src)])
    assert listing(src) == ["sub"] and listing(src / "sub") == []


def test_output_next_to_or_above_the_source_is_allowed(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    write_new_file(str(tmp_path / "m.json"), b"x", protected=[str(src)])
    assert (tmp_path / "m.json").exists()


def test_sibling_with_a_common_name_prefix_is_not_confused_with_the_source(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src-out").mkdir()
    write_new_file(str(tmp_path / "src-out" / "m.json"), b"x", protected=[str(tmp_path / "src")])


def test_output_equal_to_the_scanned_archive_is_refused(tmp_path: Path) -> None:
    z = tmp_path / "p.zip"
    z.write_bytes(b"PK")
    with pytest.raises(OutputError):
        write_new_file(str(z), b"x", protected=[str(z)])
    assert z.read_bytes() == b"PK"


def test_output_inside_source_through_a_path_alias_is_refused(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "sub").mkdir(parents=True)
    alias = str(src / "sub" / ".." / "sub" / "m.json")  # lexically different, same directory
    with pytest.raises(OutputError):
        write_new_file(alias, b"x", protected=[str(src)])
    assert listing(src / "sub") == []


# -- names ------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["", ".", ".."])
def test_degenerate_names_are_refused(tmp_path: Path, name: str) -> None:
    with pytest.raises(OutputError):
        write_new_file(str(tmp_path) + os.sep + name if name else str(tmp_path) + os.sep, b"x")


def test_overlong_name_is_refused(tmp_path: Path) -> None:
    with pytest.raises(OutputError, match="too long"):
        write_new_file(str(tmp_path / ("x" * 300)), b"x")


@pytest.mark.skipif(not WINDOWS, reason="Windows name rules")
@pytest.mark.parametrize(
    "name", ["CON", "nul.json", "COM1", "a:stream", "m.json.", "m.json ", "a*b", "a?b"]
)
def test_windows_unsafe_names_are_refused(tmp_path: Path, name: str) -> None:
    with pytest.raises(OutputError):
        write_new_file(str(tmp_path / name), b"x")
    assert listing(tmp_path) == []


@pytest.mark.skipif(WINDOWS, reason="control characters are invalid in Windows names")
def test_control_characters_in_the_name_are_refused(tmp_path: Path) -> None:
    with pytest.raises(OutputError, match="control"):
        write_new_file(str(tmp_path / "a\nb"), b"x")


# -- atomicity: no partial manifests ---------------------------------------------------------------


def test_failure_while_writing_leaves_nothing_behind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(fd: int, data: bytes) -> None:
        os.write(fd, data[:3])  # a partial write happens first
        raise OSError("disk full")

    monkeypatch.setattr(safeout, "_write_all", boom)
    with pytest.raises(OutputError, match="cannot write"):
        write_new_file(str(tmp_path / "m.json"), b"0123456789")
    assert listing(tmp_path) == []


def test_failure_before_publish_leaves_nothing_behind(tmp_path: Path) -> None:
    def hook() -> None:
        raise OSError("interrupted")

    with pytest.raises(OutputError):
        write_new_file(str(tmp_path / "m.json"), b"x", _hook=hook)
    assert listing(tmp_path) == []


def test_final_name_never_exists_until_the_content_is_complete(tmp_path: Path) -> None:
    seen: dict[str, object] = {}

    def hook() -> None:
        seen["final_exists"] = (tmp_path / "m.json").exists()
        seen["tmp"] = [n for n in listing(tmp_path) if n.endswith(".tmp")]
        tmp = tmp_path / str(seen["tmp"][0])  # type: ignore[index]
        seen["tmp_size"] = tmp.stat().st_size

    write_new_file(str(tmp_path / "m.json"), b"x" * 1234, _hook=hook)
    assert seen["final_exists"] is False and seen["tmp_size"] == 1234


def test_a_file_that_appears_before_publish_is_not_replaced(tmp_path: Path) -> None:
    """The race the pre-check cannot close: someone creates the final name at the last moment."""

    def hook() -> None:
        (tmp_path / "m.json").write_bytes(b"attacker")

    with pytest.raises(OutputError, match="already exists"):
        write_new_file(str(tmp_path / "m.json"), b"mine", _hook=hook)
    assert (tmp_path / "m.json").read_bytes() == b"attacker"
    assert listing(tmp_path) == ["m.json"]  # and our temporary file was removed


def test_a_symlink_that_appears_before_publish_is_not_followed(tmp_path: Path) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"keep")

    def hook() -> None:
        make_symlink(tmp_path / "m.json", victim)

    with pytest.raises(OutputError):
        write_new_file(str(tmp_path / "m.json"), b"mine", _hook=hook)
    assert victim.read_bytes() == b"keep"


@pytest.mark.skipif(WINDOWS, reason="POSIX descriptor-relative creation")
def test_parent_swapped_for_a_symlink_mid_write_cannot_redirect_the_output(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()

    def hook() -> None:
        out.rename(tmp_path / "moved")
        make_symlink(tmp_path / "out", elsewhere, directory=True)

    write_new_file(str(out / "m.json"), b"x", _hook=hook)
    assert listing(elsewhere) == []  # nothing followed the swapped-in link
    assert (tmp_path / "moved" / "m.json").read_bytes() == b"x"  # written where we opened it
    (tmp_path / "out").unlink()


@pytest.mark.skipif(not WINDOWS, reason="Windows directory pinning")
def test_pinned_parent_cannot_be_renamed_while_writing(tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    outcome: dict[str, bool] = {}

    def hook() -> None:
        try:
            os.rename(out, tmp_path / "moved")
            outcome["renamed"] = True
        except OSError:
            outcome["renamed"] = False

    write_new_file(str(out / "m.json"), b"x", _hook=hook)
    assert outcome == {"renamed": False}
    assert (out / "m.json").read_bytes() == b"x"


def test_8_3_short_names_do_not_cause_false_refusals(tmp_path: Path) -> None:
    """Windows temp directories often contain 8.3 aliases; those are not links."""
    folder = tmp_path / "A Long Directory Name"
    folder.mkdir()
    write_new_file(str(folder / "m.json"), b"x")
    assert (folder / "m.json").exists()
    if sys.platform == "win32":
        import ctypes

        buf = ctypes.create_unicode_buffer(512)
        if ctypes.windll.kernel32.GetShortPathNameW(str(folder), buf, 512):
            short = Path(buf.value)
            write_new_file(str(short / "m2.json"), b"y")
            assert (folder / "m2.json").read_bytes() == b"y"


def test_temporary_name_collision_is_refused_and_the_other_file_is_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("bookish_qa.safeout.secrets.token_hex", lambda _n: "0" * 16)
    victim = tmp_path / ".bq-0000000000000000.tmp"
    victim.write_bytes(b"precious" * 10)
    with pytest.raises(OutputError):
        write_new_file(str(tmp_path / "m.json"), b"x")
    assert victim.read_bytes() == b"precious" * 10
    assert not (tmp_path / "m.json").exists()


def test_existing_path_is_refused_before_any_temporary_file_is_created(tmp_path: Path) -> None:
    """The early existence check is a distinct layer: the write hook (run after the temporary file
    exists) must never be reached for an existing destination."""
    target = tmp_path / "out.json"
    target.write_bytes(b"precious")

    def must_not_run() -> None:
        raise AssertionError("a temporary file was created for an existing destination")

    with pytest.raises(OutputError, match="already exists"):
        write_new_file(str(target), b"new", _hook=must_not_run)
    assert listing(tmp_path) == ["out.json"]
