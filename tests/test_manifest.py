"""M4: manifest schema validation, BQ200-BQ206 on directories and ZIPs, hashing budget (KL-050)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from bookish_qa import hashing, manifest
from bookish_qa.cli import main
from bookish_qa.config import ScanConfig
from bookish_qa.manifest import (
    MAX_MANIFEST_BYTES,
    load_manifest,
    parse_manifest,
    path_problems,
    serialize_manifest,
)
from bookish_qa.models import Entry, EntryKind, ManifestEntry, Severity
from bookish_qa.safefs import containment_supported, sha256_contained
from bookish_qa.scanner import scan_directory, scan_zip

from .conftest import make_symlink, make_tree, snapshot
from .zipbuilder import Member, build_zip

H = hashlib.sha256


def sha(data: bytes) -> str:
    return H(data).hexdigest()


def doc(files: Any = None, **over: object) -> bytes:
    base: dict[str, object] = {
        "schema": "bookish-qa-manifest",
        "schema_version": 1,
        "hash_algorithm": "sha256",
        "files": files if files is not None else [],
    }
    base.update(over)
    return json.dumps(base).encode()


def entry(path: str, data: bytes) -> dict[str, object]:
    return {"path": path, "size": len(data), "sha256": sha(data)}


def invalid(data: bytes) -> str:
    state = parse_manifest(data)
    assert state.status == "invalid", state
    assert [p.code for p in state.problems] == ["BQ201"]
    return state.reason


# -- schema: strictness ------------------------------------------------------------------------


def test_valid_manifest_loads_and_is_sorted() -> None:
    state = parse_manifest(doc([entry("b", b"2"), entry("a", b"1")]))
    assert state.status == "loaded" and not state.problems
    assert [e.path for e in state.entries] == ["a", "b"]


@pytest.mark.parametrize(
    ("data", "needle"),
    [
        (b"", "JSON"),
        (b"\xff\xfe", "UTF-8"),
        (b"\xef\xbb\xbf" + doc(), "JSON"),  # BOM
        (b"[]", "object"),
        (b"null", "object"),
        (doc(schema="other"), "schema must"),
        (doc(schema_version=2), "schema_version"),
        (doc(schema_version=True), "schema_version"),
        (doc(schema_version=1.0), "schema_version"),
        (doc(hash_algorithm="md5"), "hash_algorithm"),
        (doc(extra=1), "unknown key"),
        (doc(files={}), "files must be an array"),
        (doc(files=["x"]), "must be an object"),
        (doc(files=[{"path": "a", "size": 1}]), "missing key"),
        (doc(files=[{**entry("a", b"1"), "mode": 1}]), "unknown key"),
        (doc(files=[{**entry("a", b"1"), "path": 5}]), "path must be a string"),
        (doc(files=[{**entry("a", b"1"), "size": -1}]), "size must"),
        (doc(files=[{**entry("a", b"1"), "size": 1.5}]), "size must"),
        (doc(files=[{**entry("a", b"1"), "size": True}]), "size must"),
        (doc(files=[{**entry("a", b"1"), "size": "1"}]), "size must"),
        (doc(files=[{**entry("a", b"1"), "size": 2**63}]), "size must"),
        (doc(files=[{**entry("a", b"1"), "sha256": "AB" * 32}]), "sha256 must"),  # uppercase
        (doc(files=[{**entry("a", b"1"), "sha256": "ab" * 31}]), "sha256 must"),
        (doc(files=[{**entry("a", b"1"), "sha256": "g" * 64}]), "sha256 must"),
        (doc(files=[{**entry("a", b"1"), "sha256": 7}]), "sha256 must"),
        (b'{"a": 1, "a": 2}', "duplicate JSON key"),
        (doc().replace(b'"files": []', b'"files": [], "files": []'), "duplicate JSON key"),
        (b'{"schema": NaN}', "not allowed"),
        (b'{"schema": Infinity}', "not allowed"),
        # Explicit nesting limit, enforced before parsing (portable across Python versions).
        (b"{" * 100_000, "nested deeper"),
        (b'{"a":' * 100_000 + b"1" + b"}" * 100_000, "nested deeper"),
        (b"[" * 100_000 + b"]" * 100_000, "nested deeper"),
        (b'{"schema_version": ' + b"9" * 5000 + b"}", "JSON"),
    ],
)
def test_invalid_manifests_are_rejected_with_bq201(data: bytes, needle: str) -> None:
    assert needle in invalid(data)


def test_duplicate_keys_inside_an_entry_are_rejected() -> None:
    raw = doc([entry("a", b"1")]).replace(b'"size": 1', b'"size": 1, "size": 2')
    assert "duplicate JSON key" in invalid(raw)


def test_a_schema_error_discards_every_declaration() -> None:
    bad = doc([entry("a", b"1"), {**entry("b", b"2"), "sha256": "zz"}])
    state = parse_manifest(bad)
    assert state.status == "invalid" and state.entries == ()


def test_oversized_manifest_file_is_rejected(tmp_path: Path) -> None:
    big = tmp_path / "m.json"
    big.write_bytes(b" " * (MAX_MANIFEST_BYTES + 1))
    state = load_manifest(str(big))
    assert state.status == "invalid" and "16 MiB" in state.problems[0].message


def test_entry_count_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(manifest, "MAX_MANIFEST_ENTRIES", 2)
    assert "more than 2 files" in invalid(doc([entry(str(i), b"x") for i in range(3)]))


# -- path safety and BQ206 -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "", "/etc/passwd", "../x", "a/../b", "a/./b", ".", "..", "a//b", "a/", "a\\b", "C:/x",
        "c:x", "a\x00b", "a\nb", "a\x7fb", "x" * 5000, "a/" + "y" * 300, "\ud800",
    ],
)  # fmt: skip
def test_unsafe_paths_are_reported_as_bq206_and_excluded(path: str) -> None:
    data = json.dumps(
        {
            "schema": "bookish-qa-manifest",
            "schema_version": 1,
            "hash_algorithm": "sha256",
            "files": [{"path": path, "size": 1, "sha256": "0" * 64}, entry("ok", b"1")],
        }
    ).encode()
    state = parse_manifest(data)
    assert state.status == "loaded"
    assert [e.path for e in state.entries] == ["ok"]
    assert [p.code for p in state.problems] == ["BQ206"]


def test_safe_unusual_paths_are_accepted() -> None:
    for p in [
        "a b/c d.txt",
        ".hidden",
        "ünï/cødé.txt",
        "a/b.c.d",
        "A/a",
        "-x",
        "~y",
        "a:b" if False else "a;b",
    ]:
        assert path_problems(p) == []


def test_duplicate_paths_are_one_finding_and_not_trusted() -> None:
    state = parse_manifest(doc([entry("a", b"1"), entry("a", b"2"), entry("b", b"3")]))
    assert [e.path for e in state.entries] == ["b"]
    assert len(state.problems) == 1 and "2 times" in state.problems[0].message


def test_self_reference_is_rejected() -> None:
    state = parse_manifest(doc([entry("m.json", b"{}"), entry("a", b"1")]), self_path="m.json")
    assert [e.path for e in state.entries] == ["a"]
    assert "names the manifest itself" in state.problems[0].message


def test_problem_list_is_bounded() -> None:
    files = [{"path": f"../{i}", "size": 0, "sha256": "0" * 64} for i in range(500)]
    state = parse_manifest(doc(files))
    assert len(state.problems) <= manifest.MAX_PROBLEMS + 1
    assert "further problematic" in state.problems[-1].message


# -- loading from disk -----------------------------------------------------------------------------


def test_missing_manifest_is_bq200_not_a_crash(tmp_path: Path) -> None:
    make_tree(tmp_path / "p", {"a": b"x"})
    result = scan_directory(tmp_path / "p", ScanConfig(manifest_path=str(tmp_path / "nope.json")))
    assert [f.rule_id for f in result.findings if f.rule_id.startswith("BQ2")] == ["BQ200"]
    assert not result.complete and "verification was not performed" in result.incomplete_reasons[0]


def test_manifest_that_is_a_directory_or_symlink_is_bq200(tmp_path: Path) -> None:
    make_tree(tmp_path / "p", {"a": b"x"})
    (tmp_path / "real.json").write_bytes(doc())
    make_symlink(tmp_path / "link.json", tmp_path / "real.json")
    for target in (tmp_path / "p", tmp_path / "link.json"):
        state = load_manifest(str(target))
        assert state.status == "missing"


# -- verification, directories ---------------------------------------------------------------------


def _tree(tmp_path: Path) -> tuple[Path, Path]:
    prod = tmp_path / "prod"
    make_tree(prod, {"a.txt": b"hello", "docs/b.txt": b"world!", "z.bin": b"\x00\x01\x02"})
    m = tmp_path / "m.json"
    m.write_bytes(
        doc(
            [
                entry("a.txt", b"hello"),
                entry("docs/b.txt", b"world!"),
                entry("z.bin", b"\x00\x01\x02"),
            ]
        )
    )
    return prod, m


def ids(result: object) -> list[tuple[str, str | None]]:
    return [(f.rule_id, f.path) for f in result.findings if f.rule_id.startswith("BQ2")]  # type: ignore[attr-defined]


@pytest.mark.skipif(not containment_supported(), reason="containment unsupported here")
def test_clean_directory_verifies_with_no_manifest_findings(tmp_path: Path) -> None:
    prod, m = _tree(tmp_path)
    result = scan_directory(prod, ScanConfig(manifest_path=str(m)))
    assert ids(result) == [] and result.complete
    assert result.manifest is not None and len(result.manifest.entries) == 3


@pytest.mark.skipif(not containment_supported(), reason="containment unsupported here")
def test_every_directory_deviation_is_reported(tmp_path: Path) -> None:
    prod, m = _tree(tmp_path)
    (prod / "a.txt").write_bytes(b"HELLO")  # same size, different content -> BQ204
    (prod / "docs" / "b.txt").write_bytes(b"short")  # different size -> BQ205 (not BQ204)
    (prod / "z.bin").unlink()  # -> BQ202
    (prod / "new.txt").write_bytes(b"n")  # -> BQ203
    result = scan_directory(prod, ScanConfig(manifest_path=str(m)))
    assert ids(result) == [
        ("BQ202", "z.bin"),
        ("BQ204", "a.txt"),
        ("BQ205", "docs/b.txt"),
        ("BQ203", "new.txt"),
    ]
    sev = {f.rule_id: f.severity for f in result.findings}
    assert sev["BQ203"] is Severity.WARNING and sev["BQ204"] is Severity.ERROR


@pytest.mark.skipif(not containment_supported(), reason="containment unsupported here")
def test_size_mismatch_file_is_not_hashed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    prod, m = _tree(tmp_path)
    (prod / "a.txt").write_bytes(b"much longer content")
    real = sha256_contained
    seen: list[str] = []

    def spy(root: Path, rel: str, **kw: int) -> str:
        seen.append(rel)
        return real(root, rel, **kw)

    monkeypatch.setattr(hashing, "sha256_contained", spy)
    scan_directory(prod, ScanConfig(manifest_path=str(m)))
    assert "a.txt" not in seen and "z.bin" in seen


def test_directory_entry_in_place_of_a_declared_file_is_bq202(tmp_path: Path) -> None:
    prod, m = _tree(tmp_path)
    (prod / "z.bin").unlink()
    (prod / "z.bin").mkdir()
    assert ("BQ202", "z.bin") in ids(scan_directory(prod, ScanConfig(manifest_path=str(m))))


def test_symlink_in_place_of_a_declared_file_is_bq202(tmp_path: Path) -> None:
    prod, m = _tree(tmp_path)
    (prod / "z.bin").unlink()
    make_symlink(prod / "z.bin", tmp_path / "m.json")
    result = scan_directory(prod, ScanConfig(manifest_path=str(m)))
    assert ("BQ202", "z.bin") in ids(result)  # a link is never counted as the declared file


def test_manifest_inside_the_scanned_tree_is_exempt_and_cannot_list_itself(tmp_path: Path) -> None:
    prod = tmp_path / "prod"
    make_tree(prod, {"a": b"1"})
    inside = prod / "MANIFEST.json"
    inside.write_bytes(doc([entry("a", b"1")]))
    result = scan_directory(prod, ScanConfig(manifest_path=str(inside)))
    assert ids(result) == []  # not BQ203 for itself
    inside.write_bytes(doc([entry("a", b"1"), entry("MANIFEST.json", b"x")]))
    result = scan_directory(prod, ScanConfig(manifest_path=str(inside)))
    assert [f.rule_id for f in result.findings if f.rule_id == "BQ206"] == ["BQ206"]
    assert "names the manifest itself" in next(
        f.message for f in result.findings if f.rule_id == "BQ206"
    )


def test_invalid_manifest_skips_verification_and_is_incomplete(tmp_path: Path) -> None:
    prod, _ = _tree(tmp_path)
    bad = tmp_path / "bad.json"
    bad.write_bytes(b"{nope")
    result = scan_directory(prod, ScanConfig(manifest_path=str(bad)))
    assert ids(result) == [("BQ201", None)]  # no flood of BQ202/BQ203
    assert not result.complete and "BQ201" in result.incomplete_reasons[0]


@pytest.mark.skipif(not containment_supported(), reason="containment unsupported here")
def test_unhashable_declared_file_is_incomplete_never_a_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prod, m = _tree(tmp_path)

    def fail(*_a: object, **_k: object) -> str:
        raise OSError("io")

    monkeypatch.setattr(hashing, "sha256_contained", fail)
    result = scan_directory(prod, ScanConfig(manifest_path=str(m)))
    assert ids(result) == []  # not BQ204
    assert not result.complete


def test_case_difference_is_missing_plus_undeclared_not_a_match(tmp_path: Path) -> None:
    prod = tmp_path / "prod"
    make_tree(prod, {"Readme.md": b"x"})
    m = tmp_path / "m.json"
    m.write_bytes(doc([entry("README.md", b"x")]))
    got = ids(scan_directory(prod, ScanConfig(manifest_path=str(m))))
    assert ("BQ202", "README.md") in got and ("BQ203", "Readme.md") in got


def test_verification_leaves_the_tree_unmodified(tmp_path: Path) -> None:
    prod, m = _tree(tmp_path)
    before = snapshot(tmp_path)
    scan_directory(prod, ScanConfig(manifest_path=str(m)))
    assert snapshot(tmp_path) == before


def test_empty_declared_file_is_verified(tmp_path: Path) -> None:
    prod = tmp_path / "prod"
    make_tree(prod, {"empty": b""})
    m = tmp_path / "m.json"
    m.write_bytes(doc([entry("empty", b"")]))
    result = scan_directory(prod, ScanConfig(manifest_path=str(m)))
    assert ids(result) == [] and result.complete
    m.write_bytes(doc([{"path": "empty", "size": 0, "sha256": "1" * 64}]))
    assert ("BQ204", "empty") in ids(scan_directory(prod, ScanConfig(manifest_path=str(m))))


# -- verification, ZIP: the same rules, same results -----------------------------------------------


def _zip(tmp_path: Path, members: dict[str, bytes], name: str = "p.zip") -> Path:
    path = tmp_path / name
    path.write_bytes(build_zip([Member(n, d) for n, d in members.items()]))
    return path


def test_clean_zip_verifies(tmp_path: Path) -> None:
    z = _zip(tmp_path, {"a.txt": b"hello", "docs/b.txt": b"world!", "empty": b""})
    m = tmp_path / "m.json"
    m.write_bytes(
        doc([entry("a.txt", b"hello"), entry("docs/b.txt", b"world!"), entry("empty", b"")])
    )
    result = scan_zip(z, ScanConfig(manifest_path=str(m)))
    assert ids(result) == [], result.findings
    assert not any("hash-verified" in r for r in result.incomplete_reasons)


def test_zip_and_directory_agree_on_the_same_content(tmp_path: Path) -> None:
    content = {"a.txt": b"hello", "docs/b.txt": b"world!"}
    prod = tmp_path / "prod"
    make_tree(prod, content)
    z = _zip(tmp_path, content)
    m = tmp_path / "m.json"
    m.write_bytes(
        doc([entry("a.txt", b"hello"), entry("docs/b.txt", b"WORLD!"), entry("gone", b"g")])
    )
    cfg = ScanConfig(manifest_path=str(m))
    d = ids(scan_directory(prod, cfg))
    zz = ids(scan_zip(z, cfg))
    assert d == zz == [("BQ202", "gone"), ("BQ204", "docs/b.txt")]


def test_zip_with_undeclared_and_size_mismatch(tmp_path: Path) -> None:
    z = _zip(tmp_path, {"a": b"123", "extra": b"e"})
    m = tmp_path / "m.json"
    m.write_bytes(doc([{"path": "a", "size": 99, "sha256": sha(b"123")}]))
    assert ids(scan_zip(z, ScanConfig(manifest_path=str(m)))) == [
        ("BQ205", "a"),
        ("BQ203", "extra"),
    ]


def test_zip_entry_with_bad_crc_is_never_trusted_as_a_hash(tmp_path: Path) -> None:
    path = tmp_path / "bad.zip"
    path.write_bytes(build_zip([Member("a", b"abc", crc=0x12345678)]))
    m = tmp_path / "m.json"
    m.write_bytes(doc([entry("a", b"abc")]))
    result = scan_zip(path, ScanConfig(manifest_path=str(m)))
    assert not any(f.rule_id == "BQ204" for f in result.findings)  # nothing to compare against
    assert not result.complete
    assert any("hash-verified" in r for r in result.incomplete_reasons)


def test_zip_manifest_with_unsafe_entry_names_the_problem(tmp_path: Path) -> None:
    z = _zip(tmp_path, {"a": b"1"})
    m = tmp_path / "m.json"
    m.write_bytes(doc([entry("a", b"1"), entry("../evil", b"1")]))
    result = scan_zip(z, ScanConfig(manifest_path=str(m)))
    assert [f.rule_id for f in result.findings if f.rule_id == "BQ206"] == ["BQ206"]


# -- KL-050: the total hashing budget is never exceeded ---------------------------------------------


@pytest.mark.skipif(not containment_supported(), reason="containment unsupported here")
def test_budget_bounds_the_bytes_actually_read_even_if_files_grow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file that grows after listing cannot make the stage read past its budgeted size."""
    prod = tmp_path / "prod"
    make_tree(prod, {"a": b"x" * 1000, "b": b"x" * 1000})
    read = {"bytes": 0}
    real_fdopen = __import__("os").fdopen

    class Counting:
        def __init__(self, fh: object) -> None:
            self.fh = fh

        def __enter__(self) -> Counting:
            return self

        def __exit__(self, *a: object) -> None:
            self.fh.close()  # type: ignore[attr-defined]

        def fileno(self) -> int:
            return self.fh.fileno()  # type: ignore[attr-defined,no-any-return]

        def read(self, n: int) -> bytes:
            data: bytes = self.fh.read(n)  # type: ignore[attr-defined]
            read["bytes"] += len(data)
            return data

    import os

    monkeypatch.setattr(os, "fdopen", lambda fd, mode: Counting(real_fdopen(fd, mode)))
    for name in ("a", "b"):  # grow both after the inventory (a huge append, far past the budget)
        with open(prod / name, "ab") as fh:
            fh.write(b"y" * 5_000_000)
    from bookish_qa.hashing import hash_candidates
    from bookish_qa.sources import DirSource

    inv = DirSource(prod).inventory()
    grown = tuple(
        Entry(e.path, e.kind, 1000) if e.kind is EntryKind.FILE else e for e in inv.entries
    )
    from dataclasses import replace

    out = hash_candidates(prod, replace(inv, entries=grown), ScanConfig(hash_total_bytes=1500))
    assert read["bytes"] <= 1500  # never more than the budget, however large the files became
    assert all(e.sha256 is None for e in out.entries)  # and nothing is hashed from a changed file


def test_budget_is_enforced_per_file_and_in_total(tmp_path: Path) -> None:
    prod = tmp_path / "prod"
    make_tree(prod, {"a": b"x" * 100, "b": b"x" * 100, "c": b"y" * 100})
    out = scan_directory(prod, ScanConfig(hash_total_bytes=250)).inventory.entries
    hashed = [e.path for e in out if e.sha256]
    assert hashed == ["a", "b"] and next(e for e in out if e.path == "c").unhashed


# -- properties ------------------------------------------------------------------------------------


@given(
    st.dictionaries(
        st.text(alphabet="abcXYZ0123456789._- ", min_size=1, max_size=12).filter(
            lambda s: not path_problems(s)
        ),
        st.binary(max_size=64),
        max_size=12,
    )
)
@settings(max_examples=80, deadline=None)
def test_serialize_parse_round_trip_and_determinism(files: dict[str, bytes]) -> None:
    entries = [ManifestEntry(p, len(d), sha(d)) for p, d in files.items()]
    a = serialize_manifest(entries)
    b = serialize_manifest(list(reversed(entries)))
    assert a == b  # input order never matters
    state = parse_manifest(a)
    assert state.status == "loaded" and not state.problems
    assert {(e.path, e.size, e.sha256) for e in state.entries} == {
        (e.path, e.size, e.sha256) for e in entries
    }


@given(st.binary(max_size=400))
@settings(max_examples=300, deadline=None)
def test_arbitrary_bytes_never_crash_the_parser(data: bytes) -> None:
    state = parse_manifest(data)
    assert state.status in ("loaded", "invalid")
    if state.status == "invalid":
        assert state.entries == ()


@given(st.text(max_size=80))
@settings(max_examples=300, deadline=None)
def test_path_problems_is_total_and_safe_paths_stay_relative(path: str) -> None:
    if not path_problems(path):
        assert not path.startswith("/") and ".." not in path.split("/") and "\\" not in path


def test_cli_manifest_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    prod, m = _tree(tmp_path)
    assert main(["scan", str(prod), "--manifest", str(m)]) == 0
    (prod / "a.txt").write_bytes(b"HELLO")
    assert main(["scan", str(prod), "--manifest", str(m)]) == 1
    out = capsys.readouterr().out
    assert "BQ204" in out and "Manifest: loaded" in out
    assert main(["scan", str(prod), "--manifest", str(tmp_path / "absent.json")]) == 1
    assert "BQ200" in capsys.readouterr().out
    assert main(["scan", str(prod), "--manifest", str(m), "--fail-on", "never"]) == 0


# -- mutation-driven additions ---------------------------------------------------------------------


def test_path_length_limit_is_exact() -> None:
    ok = "/".join(["a"] * 2047) + "/aa"  # exactly 4096 characters
    assert len(ok) == manifest.MAX_PATH_CHARS
    too_long = ok + "a"
    assert manifest.path_problems(ok) == []
    problems = manifest.path_problems(too_long)
    assert problems and "4096" in " ".join(problems)


def test_manifest_that_is_a_directory_says_so(tmp_path: Path) -> None:
    make_tree(tmp_path / "p", {"a": b"x"})
    state = load_manifest(str(tmp_path / "p"))
    assert state.status == "missing" and "not a regular file" in state.reason


def _manifest_with_depth(depth: int) -> bytes:
    """A document whose 'files' value is nested ``depth`` arrays deep (otherwise schema-valid)."""
    return (
        b'{"schema": "bookish-qa-manifest", "schema_version": 1, "hash_algorithm": "sha256", '
        b'"files": ' + b"[" * depth + b"]" * depth + b"}"
    )


def test_nesting_limit_is_enforced_before_json_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    """The guard must not rely on the interpreter's recursion handling: json.loads is never reached."""

    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("json.loads must not run on over-deep input")

    monkeypatch.setattr("bookish_qa.manifest.json.loads", boom)
    state = parse_manifest(_manifest_with_depth(manifest.MAX_NESTING))  # top object + 8 arrays = 9
    assert state.status == "invalid"
    assert "nested deeper" in state.reason


def test_nesting_limit_boundary_and_strings_do_not_count() -> None:
    # Depth exactly at the limit is passed on to the parser (then rejected by the schema, not by depth).
    at_limit = parse_manifest(_manifest_with_depth(manifest.MAX_NESTING - 1))
    assert "nested deeper" not in at_limit.reason
    # Brackets, braces and escaped quotes inside strings never count towards the depth.
    tricky = b'{"schema": "[[[[[[[[[[[[{{{{{{{{{{\\" [[[[[[[[[[", "x": 1}'
    assert "nested deeper" not in parse_manifest(tricky).reason
    # A realistic, large, valid manifest is unaffected.
    assert parse_manifest(doc()).status == "loaded"


def test_nesting_limit_is_eight_levels_with_literal_boundary_documents() -> None:
    """Literal depths (not derived from the constant) so weakening the limit is detected."""
    assert manifest.MAX_NESTING == 8
    head = b'{"schema": "bookish-qa-manifest", "schema_version": 1, "hash_algorithm": "sha256", "files": '
    over = parse_manifest(head + b"[" * 8 + b"]" * 8 + b"}")  # object + 8 arrays = depth 9
    assert over.status == "invalid" and "nested deeper" in over.reason
    ok = parse_manifest(head + b"[" * 7 + b"]" * 7 + b"}")  # depth 8: allowed by the guard
    assert "nested deeper" not in ok.reason
