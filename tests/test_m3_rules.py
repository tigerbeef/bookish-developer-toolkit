"""M3: BQ003, BQ005, BQ006, BQ007, BQ008, the glob matcher and the hashing stage."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from bookish_qa import hashing
from bookish_qa.cli import main
from bookish_qa.config import ScanConfig
from bookish_qa.errors import LimitError
from bookish_qa.globs import glob_match
from bookish_qa.models import Entry, EntryKind, Inventory
from bookish_qa.rules import files, run_rules
from bookish_qa.safefs import ContainmentError, ContainmentUnavailableError, containment_supported
from bookish_qa.scanner import scan_directory, scan_zip

from .conftest import make_tree
from .zipbuilder import Member, build_zip

F, D = EntryKind.FILE, EntryKind.DIRECTORY


def inv(*entries: Entry, kind: str = "directory") -> Inventory:
    return Inventory("root", kind, tuple(sorted(entries, key=lambda e: e.path)))


# -- glob matcher -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "path", "expected"),
    [
        ("README.md", "README.md", True),
        ("README.md", "docs/README.md", False),
        ("**/README.md", "README.md", True),
        ("**/README.md", "a/b/README.md", True),
        ("*.txt", "a.txt", True),
        ("*.txt", "d/a.txt", False),
        ("docs/*", "docs/a.md", True),
        ("docs/*", "docs/x/a.md", False),
        ("docs/**", "docs/x/y/a.md", True),
        ("docs/**", "docs", True),
        ("file?.bin", "file1.bin", True),
        ("file?.bin", "file12.bin", False),
        ("[ab].txt", "a.txt", True),
        ("[ab].txt", "c.txt", False),
        ("README.md", "readme.md", False),  # case-sensitive by design
        ("/README.md", "README.md", True),
    ],
)
def test_glob_semantics(pattern: str, path: str, expected: bool) -> None:
    assert glob_match(pattern, path) is expected


@given(st.text(alphabet="ab/.", min_size=1, max_size=20))
def test_a_literal_pattern_matches_itself(path: str) -> None:
    if "**" in path or path.strip("/") != path or "//" in path:
        return
    assert glob_match(path, path)


def test_glob_deep_pattern_does_not_blow_up() -> None:
    assert not glob_match("**/" * 30 + "x", "a/" * 60 + "y")


# -- BQ003 / BQ006 / BQ007 --------------------------------------------------------------------------


def test_bq003_reports_each_missing_pattern_scan_level() -> None:
    cfg = ScanConfig(required=("README.md", "LICENSE*", "**/cover.png"))
    found = list(
        files.bq003_missing_required(inv(Entry("README.md", F, 1), Entry("a/cover.png", F, 1)), cfg)
    )
    assert [(f.rule_id, f.path) for f in found] == [("BQ003", None)]
    assert "LICENSE*" in found[0].message


def test_bq003_a_directory_does_not_satisfy_a_required_file() -> None:
    cfg = ScanConfig(required=("docs",))
    assert list(files.bq003_missing_required(inv(Entry("docs", D)), cfg))


def test_bq006_only_when_an_allow_list_is_given() -> None:
    entries = inv(Entry("a.txt", F, 1), Entry("b.exe", F, 1), Entry("d", D))
    assert list(files.bq006_unexpected(entries, ScanConfig())) == []
    found = list(files.bq006_unexpected(entries, ScanConfig(allowed=("*.txt",))))
    assert [f.path for f in found] == ["b.exe"]


def test_bq007_threshold_is_strictly_greater() -> None:
    entries = inv(Entry("a", F, 10), Entry("b", F, 11), Entry("c", F, None))
    cfg = ScanConfig(max_file_size=10)
    assert [f.path for f in files.bq007_size(entries, cfg)] == ["b"]
    assert list(files.bq007_size(entries, ScanConfig())) == []


def test_rules_off_by_default_produce_nothing() -> None:
    entries = inv(Entry("a.txt", F, 99))
    assert {f.rule_id for f in run_rules(entries)} == set()


# -- BQ005 ------------------------------------------------------------------------------------------


def _hashed(path: str, data: bytes) -> Entry:
    return Entry(path, F, len(data), sha256=hashlib.sha256(data).hexdigest())


def test_bq005_first_path_is_the_original_and_others_are_reported() -> None:
    entries = inv(
        _hashed("b.bin", b"x"), _hashed("a.bin", b"x"), _hashed("c.bin", b"x"), _hashed("d", b"y")
    )
    found = list(files.bq005_duplicates(entries))
    assert [f.path for f in found] == ["b.bin", "c.bin"]
    assert all('"a.bin"' in f.message for f in found)


def test_bq005_ignores_empty_files_and_unhashed_entries() -> None:
    entries = inv(
        Entry("a", F, 0, sha256="0" * 64),
        Entry("b", F, 0, sha256="0" * 64),
        Entry("c", F, 5),
        Entry("d", F, 5),
    )
    assert list(files.bq005_duplicates(entries)) == []


def test_directory_scan_finds_real_duplicates_by_content_not_name(tmp_path: Path) -> None:
    make_tree(
        tmp_path,
        {"one.bin": b"same-content", "sub/two.dat": b"same-content", "three": b"other-content!"},
    )
    result = scan_directory(tmp_path)
    dups = [f for f in result.findings if f.rule_id == "BQ005"]
    assert [f.path for f in dups] == ["sub/two.dat"]
    assert result.complete


def test_same_size_different_content_is_not_a_duplicate(tmp_path: Path) -> None:
    make_tree(tmp_path, {"a": b"aaaa", "b": b"aaab"})
    assert [f for f in scan_directory(tmp_path).findings if f.rule_id == "BQ005"] == []


def test_unique_sizes_are_never_hashed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_tree(tmp_path, {"a": b"1", "b": b"22", "c": b"333"})

    def boom(*_a: object, **_k: object) -> str:
        raise AssertionError("must not hash files with a unique size")

    monkeypatch.setattr(hashing, "sha256_contained", boom)
    assert scan_directory(tmp_path).complete


# -- hashing stage: failure is never silent ---------------------------------------------------------


def _dup_tree(tmp_path: Path) -> None:
    make_tree(tmp_path, {"a": b"x" * 100, "b": b"x" * 100})


def test_hash_size_cap_is_reported_as_incomplete(tmp_path: Path) -> None:
    _dup_tree(tmp_path)
    result = scan_directory(tmp_path, ScanConfig(hash_max_bytes=50))
    assert not result.complete
    assert any("hash-based checks" in r for r in result.incomplete_reasons)
    assert [e.unhashed for e in result.inventory.entries] == [
        "file over the hashing size limit"
    ] * 2


def test_hash_total_budget_stops_hashing_deterministically(tmp_path: Path) -> None:
    make_tree(tmp_path, {"a": b"x" * 100, "b": b"x" * 100, "c": b"y" * 100})
    result = scan_directory(tmp_path, ScanConfig(hash_total_bytes=150))
    by = {e.path: e for e in result.inventory.entries}
    assert by["a"].sha256 and by["b"].unhashed == "hashing byte budget exhausted"
    assert by["c"].unhashed == "hashing byte budget exhausted"
    assert not result.complete


def test_containment_unavailable_fails_safely_without_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _dup_tree(tmp_path)

    def unavailable(*_a: object, **_k: object) -> str:
        raise ContainmentUnavailableError("no")

    monkeypatch.setattr(hashing, "sha256_contained", unavailable)
    result = scan_directory(tmp_path)
    assert not result.complete
    assert {e.unhashed for e in result.inventory.entries} == {
        "containment unavailable on this platform"
    }
    assert [f for f in result.findings if f.rule_id == "BQ005"] == []


@pytest.mark.skipif(not containment_supported(), reason="containment unsupported here")
def test_file_replaced_by_link_between_listing_and_hashing_is_not_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bookish_qa import safefs

    from .conftest import make_symlink

    root, outside = tmp_path / "root", tmp_path / "outside"
    make_tree(root, {"a": b"x" * 100, "b": b"x" * 100})
    make_tree(outside, {"secret": b"x" * 100})
    real = safefs.sha256_contained
    swapped: list[str] = []

    def swap_then_hash(r: Path, rel: str, **kw: int) -> str:
        if rel == "a" and not swapped:  # attacker swaps 'a' after the inventory was taken
            (root / "a").unlink()
            make_symlink(root / "a", outside / "secret")
            swapped.append(rel)
        return real(r, rel, **kw)

    monkeypatch.setattr(hashing, "sha256_contained", swap_then_hash)
    result = scan_directory(root)
    by = {e.path: e for e in result.inventory.entries}
    assert by["a"].sha256 is None and by["a"].unhashed
    assert not result.complete
    assert [f for f in result.findings if f.rule_id == "BQ005"] == []


def test_scan_does_not_modify_the_tree_when_hashing(tmp_path: Path) -> None:
    from .conftest import snapshot

    _dup_tree(tmp_path)
    before = snapshot(tmp_path)
    scan_directory(tmp_path)
    assert snapshot(tmp_path) == before


# -- ZIP duplicates ---------------------------------------------------------------------------------


def test_zip_duplicates_use_streamed_verified_hashes(tmp_path: Path) -> None:
    data = build_zip(
        [
            Member("a.bin", b"payload-1"),
            Member("d/b.bin", b"payload-1", method=0),
            Member("c", b"other"),
        ]
    )
    p = tmp_path / "x.zip"
    p.write_bytes(data)
    result = scan_zip(p)
    assert [(f.rule_id, f.path) for f in result.findings] == [("BQ005", "d/b.bin")]
    assert (
        next(e for e in result.inventory.entries if e.path == "a.bin").sha256
        == hashlib.sha256(b"payload-1").hexdigest()
    )


def test_zip_entry_with_bad_crc_is_never_hashed(tmp_path: Path) -> None:
    data = build_zip([Member("a", b"same", crc=1), Member("b", b"same", crc=1)])
    p = tmp_path / "x.zip"
    p.write_bytes(data)
    result = scan_zip(p)
    assert all(e.sha256 is None for e in result.inventory.entries)
    assert "BQ005" not in {f.rule_id for f in result.findings}


# -- BQ008 ------------------------------------------------------------------------------------------


def names(*paths: str, kind: str = "directory") -> list[tuple[str, str]]:
    found = files.bq008_portability(inv(*(Entry(p, F, 1) for p in paths), kind=kind))
    return [(f.path or "", f.message) for f in found]


@pytest.mark.parametrize(
    "name", ["CON", "con.txt", "Nul.tar.gz", "COM1", "lpt9.log", "COM¹", "AUX "]
)
def test_bq008_reserved_windows_names(name: str) -> None:
    assert any("reserved Windows device name" in m for _, m in names(f"d/{name}"))


@pytest.mark.parametrize("name", ["CONSOLE", "COM10", "com", "xcon", "LPT0.txt"])
def test_bq008_lookalikes_are_not_reserved(name: str) -> None:
    assert names(f"d/{name}") == []


@pytest.mark.parametrize(
    "name", ["a:b", 'q"x', "a|b", "a?b", "a*b", "a<b", "a>b", "a\x01b", "a\x7fb"]
)
def test_bq008_invalid_characters(name: str) -> None:
    assert any("invalid on Windows" in m for _, m in names(name))


def test_bq008_backslash_is_a_portability_issue_in_directories_but_bq100_owns_it_in_zips() -> None:
    assert any("invalid on Windows" in m for _, m in names("a\\b"))
    assert names("a\\b", kind="zip") == []


@pytest.mark.parametrize("name", ["trailing.", "trailing ", "x/dir. "])
def test_bq008_trailing_dot_or_space(name: str) -> None:
    assert any("ends with a space or dot" in m for _, m in names(name))


def test_bq008_invisible_bidi_and_surrogates() -> None:
    assert any("invisible" in m for _, m in names("report‮gpj.exe"))
    assert any("invisible" in m for _, m in names("a​b"))
    assert any("undecodable" in m for _, m in names("bad\udcffname"))


def test_bq008_length_limits() -> None:
    assert any("255 bytes" in m for _, m in names("é" * 130))  # 260 bytes, 130 chars
    long_only = names("/".join(["d" * 30] * 10))
    assert len(long_only) == 1 and "MAX_PATH" in long_only[0][1]


def test_bq008_long_path_alone_is_info_severity() -> None:
    found = list(files.bq008_portability(inv(Entry("/".join(["d" * 30] * 10), F, 1))))
    assert [f.severity.label for f in found] == ["info"]


def test_bq008_nfc_and_case_collisions_for_directories_only() -> None:
    nfd = "café.txt"
    assert any("NFC" in m for _, m in names(nfd))
    collisions = names("Readme.md", "README.MD")
    assert any("only by case" in m for _, m in collisions)
    assert names("Readme.md", "README.MD", kind="zip") == []  # BQ105 covers archives


def test_bq008_clean_names_pass() -> None:
    assert names("docs/guide.md", "assets/img-01.png", "café/日本語.txt") == []


@given(st.text(max_size=40))
def test_bq008_never_crashes_and_is_deterministic(name: str) -> None:
    safe = name.replace("/", "_") or "x"
    assert names(safe) == names(safe)


# -- CLI --------------------------------------------------------------------------------------------


def test_cli_require_and_exit_code(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    make_tree(tmp_path, {"a.txt": b"hello"})
    assert main(["scan", str(tmp_path), "--require", "README.md"]) == 1
    assert "BQ003" in capsys.readouterr().out
    assert main(["scan", str(tmp_path), "--require", "a.txt"]) == 0


def test_cli_allow_and_max_file_size(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    make_tree(tmp_path, {"a.txt": b"x" * 2048, "b.exe": b"y"})
    code = main(
        ["scan", str(tmp_path), "--allow", "*.txt", "--max-file-size", "1K", "--fail-on", "warning"]
    )
    out = capsys.readouterr().out
    assert code == 1 and "BQ006" in out and "BQ007" in out and "b.exe" in out


@pytest.mark.parametrize("bad", ["0", "-5", "1.5M", "abc", "", "M"])
def test_cli_rejects_invalid_sizes(
    bad: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["scan", str(tmp_path), "--max-file-size", bad])
    assert exc.value.code == 2
    assert "invalid size" in capsys.readouterr().err


def test_cli_rejects_empty_glob(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["scan", str(tmp_path), "--require", "/"])
    assert exc.value.code == 2


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (LimitError("big"), "file grew past the hashing size limit"),
        (OSError("io"), "read error"),
        (
            ContainmentError("link"),
            "path could not be opened safely (link, swap or not a regular file)",
        ),
    ],
)
def test_every_hash_failure_is_recorded_not_swallowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exc: Exception, expected: str
) -> None:
    _dup_tree(tmp_path)

    def fail(*_a: object, **_k: object) -> str:
        raise exc

    monkeypatch.setattr(hashing, "sha256_contained", fail)
    result = scan_directory(tmp_path)
    assert {e.unhashed for e in result.inventory.entries} == {expected}
    assert not result.complete


# -- files modified during hashing (M3 closing review) -----------------------------------------------


@pytest.mark.skipif(not containment_supported(), reason="containment unsupported here")
def test_file_that_changes_size_during_hashing_is_unhashed_and_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bookish_qa import safefs

    _dup_tree(tmp_path)
    real = safefs.sha256_contained
    changed: list[str] = []

    def grow_then_hash(r: Path, rel: str, **kw: int) -> str:
        if not changed:  # a writer appends after the inventory recorded the size
            with open(Path(r) / rel, "ab") as fh:
                fh.write(b"more")
            changed.append(rel)
        return real(r, rel, **kw)

    monkeypatch.setattr(hashing, "sha256_contained", grow_then_hash)
    result = scan_directory(tmp_path)
    by = {e.path: e for e in result.inventory.entries}
    assert by[changed[0]].sha256 is None
    assert by[changed[0]].unhashed == "file changed while it was being hashed"
    assert not result.complete


@pytest.mark.skipif(not containment_supported(), reason="containment unsupported here")
def test_sha256_contained_rejects_stale_expected_size_and_mtime_change(tmp_path: Path) -> None:
    import os

    from bookish_qa.safefs import FileChangedError, sha256_contained

    (tmp_path / "f").write_bytes(b"abcd")
    assert sha256_contained(tmp_path, "f", expected_size=4)
    with pytest.raises(FileChangedError):
        sha256_contained(tmp_path, "f", expected_size=5)
    with pytest.raises(FileChangedError):
        sha256_contained(tmp_path, "f", expected_size=3)
    assert os.stat(tmp_path / "f").st_size == 4  # the scan never modifies the file


def test_unhashed_file_exit_codes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _dup_tree(tmp_path)

    def fail(*_a: object, **_k: object) -> str:
        raise OSError("io")

    monkeypatch.setattr(hashing, "sha256_contained", fail)
    assert main(["scan", str(tmp_path)]) == 0  # incomplete alone does not fail the default gate...
    out = capsys.readouterr().out
    assert (
        "INCOMPLETE" in out
        and "hash-based checks (BQ005 duplicates, BQ204 manifest) are partial" in out
    )
    assert "PASS" not in out.replace(
        "PASS (INCOMPLETE", ""
    )  # ...but is never shown as a clean pass
    assert main(["scan", str(tmp_path), "--require-complete"]) == 1
    capsys.readouterr()


def test_duplicate_warning_only_fails_when_asked(tmp_path: Path) -> None:
    _dup_tree(tmp_path)
    assert main(["scan", str(tmp_path)]) == 0
    assert main(["scan", str(tmp_path), "--fail-on", "warning"]) == 1


def test_component_length_boundary_is_255_bytes() -> None:
    ok = list(files.bq008_portability(inv(Entry("a" * 255, F, 1))))
    assert ok == []
    bad = list(files.bq008_portability(inv(Entry("a" * 256, F, 1))))
    assert len(bad) == 1 and "255 bytes" in bad[0].message


@pytest.mark.skipif(not containment_supported(), reason="containment unsupported here")
@pytest.mark.parametrize("how", ["append", "mtime"])
def test_direct_hashing_detects_modification_without_expected_size(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    import os

    from bookish_qa import safefs
    from bookish_qa.safefs import FileChangedError

    target = tmp_path / "big"
    target.write_bytes(b"x" * 200_000)  # several 64 KiB chunks
    real_fdopen = os.fdopen

    class Wrapper:
        def __init__(self, fh: Any) -> None:
            self._fh, self._done = fh, False

        def __enter__(self) -> Wrapper:
            return self

        def __exit__(self, *_a: object) -> None:
            self._fh.close()

        def fileno(self) -> int:
            return int(self._fh.fileno())

        def read(self, n: int) -> bytes:
            data = bytes(self._fh.read(n))
            if not self._done:  # a writer touches the file after the first chunk was read
                self._done = True
                if how == "append":
                    with open(target, "ab") as w:
                        w.write(b"y")
                else:
                    st = os.stat(target)
                    os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
            return data

    monkeypatch.setattr(os, "fdopen", lambda fd, mode: Wrapper(real_fdopen(fd, mode)))
    with pytest.raises(FileChangedError):
        safefs.sha256_contained(tmp_path, "big")
