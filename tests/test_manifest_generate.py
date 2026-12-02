"""M4: `manifest generate` - determinism, refusal to describe what it cannot hash, source safety."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from bookish_qa import hashing
from bookish_qa.cli import main
from bookish_qa.config import ScanConfig
from bookish_qa.manifest import parse_manifest
from bookish_qa.manifest_gen import ManifestGenerationError, build_manifest
from bookish_qa.safefs import containment_supported

from .conftest import make_symlink, make_tree, snapshot
from .zipbuilder import Member, build_zip

pytestmark = pytest.mark.skipif(not containment_supported(), reason="containment unsupported here")

CONTENT = {"a.txt": b"hello", "docs/b.txt": b"world!", "z/deep/c.bin": b"\x00\x01", "empty": b""}


def gen(tmp_path: Path, *extra: str) -> tuple[int, Path]:
    out = tmp_path / "out" / "m.json"
    out.parent.mkdir(exist_ok=True)
    return main(["manifest", "generate", str(tmp_path / "prod"), "--output", str(out), *extra]), out


# -- determinism and content -----------------------------------------------------------------------


def test_manifest_content_is_canonical_and_correct(tmp_path: Path) -> None:
    make_tree(tmp_path / "prod", CONTENT)
    data, count = build_manifest(tmp_path / "prod")
    assert count == 4 and data.endswith(b"\n") and b"\r" not in data
    doc = json.loads(data)
    assert list(doc) == sorted(doc)  # sorted keys
    assert [f["path"] for f in doc["files"]] == sorted(CONTENT)
    for f in doc["files"]:
        assert f["sha256"] == hashlib.sha256(CONTENT[f["path"]]).hexdigest()
        assert f["size"] == len(CONTENT[f["path"]])
    assert data.isascii()
    assert str(tmp_path).encode() not in data  # no absolute paths, no timestamps, no host data


def test_output_is_independent_of_creation_order_and_repeatable(tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    make_tree(a, dict(CONTENT))
    make_tree(b, dict(reversed(list(CONTENT.items()))))
    first = build_manifest(a)[0]
    assert build_manifest(a)[0] == first == build_manifest(b)[0]


def test_unicode_names_are_ascii_escaped_and_round_trip(tmp_path: Path) -> None:
    names = {"ünï/cødé.txt": b"1", "日本語.txt": b"2", "emoji \U0001f600.txt": b"3"}
    make_tree(tmp_path / "prod", dict(names))
    data = build_manifest(tmp_path / "prod")[0]
    assert data.isascii()
    state = parse_manifest(data)
    assert {e.path for e in state.entries} == set(names) and not state.problems


def test_directory_and_zip_with_the_same_content_give_identical_manifests(tmp_path: Path) -> None:
    make_tree(tmp_path / "prod", dict(CONTENT))
    z = tmp_path / "p.zip"
    z.write_bytes(build_zip([Member(n, d) for n, d in CONTENT.items()]))
    assert build_manifest(tmp_path / "prod")[0] == build_manifest(z)[0]


def test_round_trip_generate_then_verify_is_clean(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    make_tree(tmp_path / "prod", dict(CONTENT))
    code, out = gen(tmp_path)
    assert code == 0 and "Wrote manifest with 4 files to m.json" in capsys.readouterr().out
    assert str(tmp_path) not in capsys.readouterr().out
    rc = main(["scan", str(tmp_path / "prod"), "--manifest", str(out), "--fail-on", "warning"])
    report = capsys.readouterr().out
    assert "BQ20" not in report and "Inspection: complete" in report
    assert rc == 1  # only BQ001 (the empty file) and BQ002; the manifest itself is clean
    assert "BQ001" in report


def test_zip_round_trip(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    z = tmp_path / "p.zip"
    z.write_bytes(build_zip([Member(n, d) for n, d in CONTENT.items() if d]))
    out = tmp_path / "m.json"
    assert main(["manifest", "generate", str(z), "--output", str(out)]) == 0
    assert main(["scan", str(z), "--manifest", str(out)]) == 0
    assert "BQ20" not in capsys.readouterr().out


@given(
    st.dictionaries(
        st.text(alphabet="abcdef01-_", min_size=1, max_size=6),
        st.binary(max_size=40),
        min_size=1,
        max_size=8,
    )
)
@settings(max_examples=40, deadline=None)
def test_generate_then_verify_always_agrees(files: dict[str, bytes]) -> None:
    import tempfile

    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        make_tree(tmp / "prod", dict(files))
        data = build_manifest(tmp / "prod")[0]
        (tmp / "m.json").write_bytes(data)
        from bookish_qa.scanner import scan_directory

        result = scan_directory(tmp / "prod", ScanConfig(manifest_path=str(tmp / "m.json")))
        assert not [f for f in result.findings if f.rule_id.startswith("BQ2")]
        assert result.complete


# -- the source is never modified ------------------------------------------------------------------


def test_generation_does_not_modify_the_source(tmp_path: Path) -> None:
    make_tree(tmp_path / "prod", dict(CONTENT))
    before = snapshot(tmp_path / "prod")
    assert gen(tmp_path)[0] == 0
    assert snapshot(tmp_path / "prod") == before


def test_scan_command_never_writes(tmp_path: Path) -> None:
    make_tree(tmp_path / "prod", dict(CONTENT))
    out = tmp_path / "out"
    out.mkdir()
    (out / "m.json").write_bytes(build_manifest(tmp_path / "prod")[0])
    before = snapshot(tmp_path)
    main(["scan", str(tmp_path / "prod"), "--manifest", str(out / "m.json")])
    assert snapshot(tmp_path) == before


# -- refusals: nothing untrustworthy is ever written ------------------------------------------------


def test_refuses_symlinks_in_the_source(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    make_tree(tmp_path / "prod", {"a": b"x"})
    make_symlink(tmp_path / "prod" / "link", tmp_path / "prod" / "a")
    code, out = gen(tmp_path)
    assert code == 3 and not out.exists()
    assert "link or special file" in capsys.readouterr().err


def test_refuses_when_a_file_cannot_be_hashed_and_says_how_to_fix_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    make_tree(tmp_path / "prod", {"big": b"x" * 5000, "small": b"y"})
    cfg = tmp_path / "c.toml"
    cfg.write_text("schema_version = 1\n[hashing]\nmax_file_bytes = 1000\n", encoding="utf-8")
    code, out = gen(tmp_path, "--config", str(cfg))
    err = capsys.readouterr().err
    assert code == 3 and not out.exists()
    assert "big" in err and "hashing size limit" in err and "[hashing]" in err
    assert gen(tmp_path)[0] == 0  # with the default limits it works


def test_refuses_when_the_total_budget_is_exhausted(tmp_path: Path) -> None:
    make_tree(tmp_path / "prod", {"a": b"x" * 100, "b": b"y" * 100})
    with pytest.raises(ManifestGenerationError, match="budget"):
        build_manifest(tmp_path / "prod", ScanConfig(hash_total_bytes=150))


def test_refuses_a_file_that_changes_while_being_hashed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bookish_qa import safefs

    make_tree(tmp_path / "prod", {"a": b"x" * 100})
    real = safefs.sha256_contained

    def grow(root: Path, rel: str, **kw: int) -> str:
        with open(Path(root) / rel, "ab") as fh:
            fh.write(b"more")
        return real(root, rel, **kw)

    monkeypatch.setattr(hashing, "sha256_contained", grow)
    with pytest.raises(ManifestGenerationError, match="changed while"):
        build_manifest(tmp_path / "prod")


def test_refuses_an_unreadable_source(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert (
        main(["manifest", "generate", str(tmp_path / "nope"), "--output", str(tmp_path / "m")]) == 3
    )
    assert "does not exist" in capsys.readouterr().err
    assert not (tmp_path / "m").exists()


@pytest.mark.parametrize(
    "members",
    [
        [Member("a", b"abc", crc=0x1234)],  # corrupt entry
        [Member("a", b"x"), Member("a", b"y")],  # duplicate names
        [Member("../evil", b"x")],  # unsafe path
        [Member("/abs", b"x")],
        [Member("link", b"a", unix_mode=0o120777)],  # symlink entry
        [Member("a", b"abc", flags=0x801)],  # encrypted
    ],
)
def test_zip_problems_refuse_generation(tmp_path: Path, members: list[Member]) -> None:
    z = tmp_path / "bad.zip"
    z.write_bytes(build_zip(members))
    with pytest.raises(ManifestGenerationError):
        build_manifest(z)


def test_not_a_zip_is_an_input_error(tmp_path: Path) -> None:
    f = tmp_path / "x.txt"
    f.write_bytes(b"not a zip")
    assert main(["manifest", "generate", str(f), "--output", str(tmp_path / "m")]) == 3
    assert not (tmp_path / "m").exists()


# -- output safety through the CLI -----------------------------------------------------------------


def test_cli_refuses_output_inside_the_source(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    make_tree(tmp_path / "prod", dict(CONTENT))
    before = snapshot(tmp_path / "prod")
    assert (
        main(
            [
                "manifest",
                "generate",
                str(tmp_path / "prod"),
                "--output",
                str(tmp_path / "prod" / "m.json"),
            ]
        )
        == 3
    )
    assert "inside the scanned directory" in capsys.readouterr().err
    assert snapshot(tmp_path / "prod") == before


def test_cli_refuses_to_overwrite(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    make_tree(tmp_path / "prod", dict(CONTENT))
    code, out = gen(tmp_path)
    assert code == 0
    first = out.read_bytes()
    assert gen(tmp_path)[0] == 3
    assert out.read_bytes() == first
    assert "already exists" in capsys.readouterr().err


def test_cli_refuses_output_over_the_scanned_zip(tmp_path: Path) -> None:
    z = tmp_path / "p.zip"
    z.write_bytes(build_zip([Member("a", b"x")]))
    before = z.read_bytes()
    assert main(["manifest", "generate", str(z), "--output", str(z)]) == 3
    assert z.read_bytes() == before


def test_cli_requires_an_explicit_output(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["manifest", "generate", str(tmp_path)])
    assert exc.value.code == 2


def test_cli_manifest_without_action_is_a_usage_error() -> None:
    assert main(["manifest"]) == 2


def test_cli_invalid_config_for_generate_exits_2(tmp_path: Path) -> None:
    make_tree(tmp_path / "prod", {"a": b"x"})
    bad = tmp_path / "c.toml"
    bad.write_text("schema_version = 1\n[hashing]\nmax_file_bytes = 0\n", encoding="utf-8")
    code, out = gen(tmp_path, "--config", str(bad))
    assert code == 2 and not out.exists()


@pytest.mark.skipif(
    sys.platform == "win32", reason="control characters are invalid in Windows names"
)
def test_error_messages_escape_hostile_file_names(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    make_tree(tmp_path / "prod", {"a\x1b[31mred\nforged line": b"x"})
    code, _ = gen(tmp_path)
    err = capsys.readouterr().err
    assert code == 3 and "\x1b" not in err and "\n" not in err.rstrip("\n")


def test_output_file_is_only_ever_the_one_requested(tmp_path: Path) -> None:
    make_tree(tmp_path / "prod", dict(CONTENT))
    code, out = gen(tmp_path)
    assert code == 0
    assert sorted(os.listdir(out.parent)) == ["m.json"]
