"""Rule tests run on in-memory inventories (no filesystem)."""

from __future__ import annotations

import pytest

from bookish_qa.models import Entry, EntryKind, Finding, Inventory, Severity
from bookish_qa.rules import RULES, files, run_rules

F, D, L, OT = EntryKind.FILE, EntryKind.DIRECTORY, EntryKind.SYMLINK, EntryKind.OTHER


def inv(*entries: Entry) -> Inventory:
    return Inventory("root", "directory", tuple(sorted(entries, key=lambda e: e.path)))


def ids(findings: list[Finding]) -> list[tuple[str, str | None]]:
    return [(f.rule_id, f.path) for f in findings]


# BQ001 -------------------------------------------------------------------------------------


def test_bq001_flags_zero_byte_files_only() -> None:
    found = list(files.bq001_empty_file(inv(Entry("a", F, 0), Entry("b", F, 1), Entry("d", D))))
    assert ids(found) == [("BQ001", "a")]
    assert found[0].severity is Severity.WARNING


@pytest.mark.parametrize(
    "name", [".gitkeep", ".keep", ".nojekyll", "pkg/__init__.py", "pkg/py.typed"]
)
def test_bq001_exempts_conventionally_empty_files(name: str) -> None:
    assert list(files.bq001_empty_file(inv(Entry(name, F, 0)))) == []


def test_bq001_skips_files_with_errors() -> None:
    assert list(files.bq001_empty_file(inv(Entry("a", F, 0, error="permission denied")))) == []


# BQ002 -------------------------------------------------------------------------------------


def test_bq002_empty_directories() -> None:
    entries = inv(
        Entry("empty", D),
        Entry("full", D), Entry("full/f", F, 1),
        Entry("only-dirs", D), Entry("only-dirs/empty-child", D),
        Entry("unknown", D, error="permission denied"),
    )  # fmt: skip
    found = list(files.bq002_empty_directory(entries))
    assert ids(found) == [("BQ002", "empty"), ("BQ002", "only-dirs/empty-child")]
    assert {f.severity for f in found} == {Severity.INFO}


def test_bq002_directory_with_only_links_is_not_empty() -> None:
    assert list(files.bq002_empty_directory(inv(Entry("d", D), Entry("d/l", L)))) == []


# BQ004 -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name", [".DS_Store", "thumbs.db", "Desktop.INI", "x/.ds_store", "a.pyc", "notes.txt~", "a.swp"]
)
def test_bq004_junk_is_warning(name: str) -> None:
    (finding,) = files.bq004_forbidden_files(inv(Entry(name, F, 1)))
    assert (finding.rule_id, finding.severity) == ("BQ004", Severity.WARNING)


@pytest.mark.parametrize(
    "name",
    [
        ".env",
        ".ENV",
        ".env.production",
        "cert.pem",
        "id_rsa",
        "ID_ED25519",
        ".npmrc",
        ".pypirc",
        "k.p12",
        "credentials.json",
    ],
)
def test_bq004_sensitive_is_error(name: str) -> None:
    (finding,) = files.bq004_forbidden_files(inv(Entry(name, F, 1)))
    assert finding.severity is Severity.ERROR
    assert "Contents were not read" in finding.message


@pytest.mark.parametrize(
    "name",
    [
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.dist",
        "README.md",
        "keynote.key",
        "envfile",
        "my.environment",
    ],
)
def test_bq004_does_not_flag_legitimate_names(name: str) -> None:
    assert list(files.bq004_forbidden_files(inv(Entry(name, F, 1)))) == []


def test_bq004_reports_only_outermost_forbidden_directory() -> None:
    entries = inv(
        Entry(".git", D), Entry(".git/config", F, 1), Entry(".git/.env", F, 1),
        Entry("src", D), Entry("src/__MACOSX", D), Entry("src/__MACOSX/._x", F, 1),
    )  # fmt: skip
    assert ids(list(files.bq004_forbidden_files(entries))) == [
        ("BQ004", ".git"),
        ("BQ004", "src/__MACOSX"),
    ]


def test_bq004_prefix_collision_is_not_treated_as_child() -> None:
    entries = inv(Entry(".git", D), Entry(".github", D), Entry(".github/ci.yml", F, 1))
    assert ids(list(files.bq004_forbidden_files(entries))) == [("BQ004", ".git")]


def test_bq004_flags_a_symlink_named_like_a_secret() -> None:
    (finding,) = files.bq004_forbidden_files(inv(Entry(".env", L)))
    assert finding.severity is Severity.ERROR


# BQ009 -------------------------------------------------------------------------------------


def test_bq009_links_and_special_files() -> None:
    found = list(
        files.bq009_links_and_special(
            inv(Entry("l", L), Entry("s", OT), Entry("e", OT, error="x"), Entry("f", F, 1))
        )
    )
    assert ids(found) == [("BQ009", "l"), ("BQ009", "s")]
    assert "not followed" in found[0].message
    assert "Special file" in found[1].message


# BQ010 -------------------------------------------------------------------------------------


def test_bq010_reports_entries_with_errors() -> None:
    found = list(
        files.bq010_unreadable(inv(Entry("a", F, 1, error="permission denied"), Entry("b", F, 1)))
    )
    assert ids(found) == [("BQ010", "a")]
    assert found[0].severity is Severity.ERROR
    assert found[0].message == "Could not be inspected: permission denied."


# registry ----------------------------------------------------------------------------------


def test_registry_contains_exactly_the_implemented_rules() -> None:
    assert [r.rule_id for r in RULES] == [
        "BQ001", "BQ002", "BQ003", "BQ004", "BQ005", "BQ006", "BQ007", "BQ008", "BQ009", "BQ010",
        "BQ100", "BQ101", "BQ102", "BQ103", "BQ104", "BQ105", "BQ106", "BQ107", "BQ108",
        "BQ200", "BQ201", "BQ202", "BQ203", "BQ204", "BQ205", "BQ206",
    ]  # fmt: skip
    assert len({r.rule_id for r in RULES}) == len(RULES)


def test_run_rules_is_sorted_and_order_independent() -> None:
    entries = [
        Entry("e", D),
        Entry("z.txt", F, 0),
        Entry(".env", F, 1),
        Entry("l", L),
        Entry("bad", F, 1, error="permission denied"),
    ]
    one = run_rules(inv(*entries))
    two = run_rules(inv(*reversed(entries)))
    assert one == two
    assert [f.severity for f in one] == sorted((f.severity for f in one), reverse=True)
