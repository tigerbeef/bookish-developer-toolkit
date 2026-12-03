"""Rule-by-rule conformance (M6 audit): every registered rule is exercised end to end.

For each of the 26 rules there is one scenario that must produce it through the real scanner
(directories and archives are built on disk or in memory; nothing is read from outside the temporary
directory) plus a clean bundle that must produce none of them. A drift test ties the registry to
``docs/rules.md`` so a rule cannot be added, renamed or re-graded without its documentation.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest

from bookish_qa.config import ScanConfig, ZipLimits
from bookish_qa.manifest_gen import build_manifest
from bookish_qa.models import ScanResult
from bookish_qa.rules import RULES
from bookish_qa.scanner import scan_path

from .conftest import make_tree
from .zipbuilder import Member, build_zip

ROOT = Path(__file__).resolve().parents[1]
Scenario = Callable[[Path], tuple[Path, ScanConfig]]


def _dir(tmp: Path, files: dict[str, bytes | None]) -> Path:
    root = tmp / "product"
    root.mkdir()
    make_tree(root, files)
    return root


def _zip(tmp: Path, members: list[Member], **kw: object) -> Path:
    path = tmp / "bundle.zip"
    path.write_bytes(build_zip(members, **kw))  # type: ignore[arg-type]
    return path


def _manifest(tmp: Path, entries: list[dict[str, object]]) -> str:
    path = tmp / "manifest.json"
    doc = {
        "files": entries,
        "hash_algorithm": "sha256",
        "schema": "bookish-qa-manifest",
        "schema_version": 1,
    }
    path.write_text(json.dumps(doc), encoding="utf-8")
    return str(path)


def _entry(path: str, data: bytes) -> dict[str, object]:
    return {"path": path, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def _with_manifest(
    tmp: Path, files: dict[str, bytes | None], entries: list[dict[str, object]]
) -> tuple[Path, ScanConfig]:
    root = _dir(tmp, files)
    return root, replace(ScanConfig(), manifest_path=_manifest(tmp, entries))


def _bq009(tmp: Path) -> tuple[Path, ScanConfig]:
    from .conftest import make_symlink

    root = _dir(tmp, {"real.txt": b"data"})
    make_symlink(root / "link.txt", root / "real.txt")
    return root, ScanConfig()


SCENARIOS: dict[str, Scenario] = {
    "BQ001": lambda t: (_dir(t, {"a.txt": b""}), ScanConfig()),
    "BQ002": lambda t: (_dir(t, {"docs/": None, "a.txt": b"x"}), ScanConfig()),
    "BQ003": lambda t: (_dir(t, {"a.txt": b"x"}), replace(ScanConfig(), required=("README.md",))),
    "BQ004": lambda t: (_dir(t, {".env": b"EXAMPLE=1"}), ScanConfig()),
    "BQ005": lambda t: (_dir(t, {"a.txt": b"same", "b.txt": b"same"}), ScanConfig()),
    "BQ006": lambda t: (_dir(t, {"a.txt": b"x"}), replace(ScanConfig(), allowed=("*.md",))),
    "BQ007": lambda t: (_dir(t, {"a.bin": b"0123456789"}), replace(ScanConfig(), max_file_size=5)),
    "BQ008": lambda t: (_zip(t, [Member("CON.txt", b"x")]), ScanConfig()),
    "BQ009": _bq009,
    "BQ010": lambda t: (_dir(t, {"a/b/c.txt": b"x"}), replace(ScanConfig(), max_depth=1)),
    "BQ100": lambda t: (_zip(t, [Member("../evil.txt", b"x")]), ScanConfig()),
    "BQ101": lambda t: (
        _zip(t, [Member("zeros.bin", bytes(200_000))]),
        replace(ScanConfig(), zip_limits=ZipLimits(max_ratio=5, ratio_min_bytes=1024)),
    ),
    "BQ102": lambda t: (
        _zip(t, [Member("a.txt", b"1"), Member("b.txt", b"2")]),
        replace(ScanConfig(), zip_limits=ZipLimits(max_entries=1)),
    ),
    "BQ103": lambda t: (_zip(t, [Member("secret.bin", b"x" * 16, flags=0x801)]), ScanConfig()),
    "BQ104": lambda t: (_zip(t, [Member("a.txt", b"hello", crc=1)]), ScanConfig()),
    "BQ105": lambda t: (_zip(t, [Member("a.txt", b"1"), Member("a.txt", b"2")]), ScanConfig()),
    "BQ106": lambda t: (_zip(t, [Member("ln", b"target", unix_mode=0o120777)]), ScanConfig()),
    "BQ107": lambda t: (_zip(t, [Member("inner.zip", b"PK\x03\x04" + bytes(30))]), ScanConfig()),
    "BQ108": lambda t: (_zip(t, [Member("a.txt", b"hello")], trailing=b"garbage"), ScanConfig()),
    "BQ200": lambda t: (
        _dir(t, {"a.txt": b"x"}),
        replace(ScanConfig(), manifest_path=str(t / "absent.json")),
    ),
    "BQ201": lambda t: (
        _dir(t, {"a.txt": b"x"}),
        replace(ScanConfig(), manifest_path=_write(t / "m.json", b"{not json")),
    ),
    "BQ202": lambda t: _with_manifest(
        t, {"a.txt": b"x"}, [_entry("a.txt", b"x"), _entry("b", b"")]
    ),
    "BQ203": lambda t: _with_manifest(
        t, {"a.txt": b"x", "extra.txt": b"y"}, [_entry("a.txt", b"x")]
    ),
    "BQ204": lambda t: _with_manifest(t, {"a.txt": b"abc"}, [_entry("a.txt", b"xyz")]),
    "BQ205": lambda t: _with_manifest(t, {"a.txt": b"abc"}, [_entry("a.txt", b"abcdef")]),
    "BQ206": lambda t: _with_manifest(t, {"a.txt": b"x"}, [_entry("../a.txt", b"x")]),
}


def _write(path: Path, data: bytes) -> str:
    path.write_bytes(data)
    return str(path)


def _ids(result: ScanResult) -> set[str]:
    return {f.rule_id for f in result.findings}


def test_every_registered_rule_has_a_scenario() -> None:
    assert [r.rule_id for r in RULES] == sorted(SCENARIOS) == list(SCENARIOS)
    assert len(RULES) == 26


@pytest.mark.parametrize("rule_id", [r.rule_id for r in RULES])
def test_rule_fires_through_the_real_scanner(rule_id: str, tmp_path: Path) -> None:
    target, cfg = SCENARIOS[rule_id](tmp_path)
    result = scan_path(target, cfg)
    assert rule_id in _ids(result), f"{rule_id} not produced; got {sorted(_ids(result))}"
    rule = next(r for r in RULES if r.rule_id == rule_id)
    severities = {f.severity.label for f in result.findings if f.rule_id == rule_id}
    if rule_id not in {"BQ004", "BQ008", "BQ100", "BQ105", "BQ108"}:  # these grade by case
        assert severities == {rule.default_severity.label}


@pytest.mark.parametrize("rule_id", [r.rule_id for r in RULES])
def test_rule_can_be_regraded(rule_id: str, tmp_path: Path) -> None:
    target, cfg = SCENARIOS[rule_id](tmp_path)
    graded = replace(cfg, severities=((rule_id, "info"),))
    result = scan_path(target, graded)
    assert {f.severity.label for f in result.findings if f.rule_id == rule_id} == {"info"}


@pytest.mark.parametrize("rule_id", [r.rule_id for r in RULES])
def test_switching_a_rule_off_is_refused_exactly_for_protected_rules(
    rule_id: str, tmp_path: Path
) -> None:
    from bookish_qa.config import PROTECTED_RULES, ConfigError
    from bookish_qa.config_file import load_config

    path = tmp_path / "bookish-qa.toml"
    path.write_text(f'schema_version = 1\n[rules.severity]\n{rule_id} = "off"\n', encoding="utf-8")
    if rule_id in PROTECTED_RULES:
        with pytest.raises(ConfigError):
            load_config(str(path))
    else:
        assert (rule_id, "off") in load_config(str(path)).scan.severities


def test_clean_bundle_triggers_none_of_the_rules(tmp_path: Path) -> None:
    root = _dir(
        tmp_path,
        {"README.md": b"# Product\n", "docs/guide.txt": b"A guide.\n", "src/app.py": b"print(1)\n"},
    )
    data, _count = build_manifest(root)
    manifest = tmp_path / "manifest.json"
    manifest.write_bytes(data)
    cfg = replace(
        ScanConfig(),
        required=("README.md",),
        allowed=("*.md", "docs/**", "src/**"),
        max_file_size=1024,
        manifest_path=str(manifest),
    )
    result = scan_path(root, cfg)
    assert result.findings == ()
    assert result.incomplete_reasons == ()


def test_clean_archive_triggers_none_of_the_rules(tmp_path: Path) -> None:
    path = _zip(tmp_path, [Member("README.md", b"# Product\n"), Member("docs/guide.txt", b"Hi\n")])
    result = scan_path(path, ScanConfig())
    assert result.findings == ()
    assert result.incomplete_reasons == ()


def _documented_severities() -> dict[str, str]:
    text = (ROOT / "docs" / "rules.md").read_text(encoding="utf-8")
    found: dict[str, str] = {}
    for line in text.splitlines():
        head = re.match(r"^### (BQ\d{3}) [-—] .*? [-·—] (.+)$", line)
        row = re.match(r"^\| (BQ\d{3}) \| (\w+) \|", line)
        if head:
            found[head.group(1)] = head.group(2).lower()
        elif row:
            found[row.group(1)] = row.group(2).lower()
    return found


def test_rules_doc_matches_the_registry() -> None:
    documented = _documented_severities()
    assert sorted(documented) == sorted(r.rule_id for r in RULES)
    for rule in RULES:
        assert rule.default_severity.label in documented[rule.rule_id], rule.rule_id


def test_every_rule_is_in_the_architecture_catalogue() -> None:
    text = (ROOT / "docs" / "architecture.md").read_text(encoding="utf-8")
    for rule in RULES:
        assert rule.rule_id in text, rule.rule_id
