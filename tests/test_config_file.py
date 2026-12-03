"""M4: strict TOML configuration, hard ceilings, pattern limits and CLI precedence."""

from __future__ import annotations

import contextlib
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from bookish_qa import config as cfgmod
from bookish_qa.cli import main
from bookish_qa.config import ConfigError, ScanConfig, ZipLimits, validate, validate_pattern
from bookish_qa.config_file import load_config, parse_config
from bookish_qa.globs import glob_match

from .conftest import make_symlink, make_tree

V1 = "schema_version = 1\n"


def parse(body: str) -> ScanConfig:
    return parse_config(V1 + body).scan


# -- the happy path ------------------------------------------------------------------------------


def test_minimal_config_equals_defaults() -> None:
    loaded = parse_config(V1)
    assert loaded.scan == ScanConfig()
    assert loaded.fail_on is None and loaded.require_complete is None


def test_full_config_round_trip() -> None:
    loaded = parse_config(
        V1
        + """
[scan]
max_entries = 5000
max_depth = 20
fail_on = "warning"
require_complete = true
[files]
required = ["README.md", "**/LICENSE*"]
allowed = ["*.md", "docs/**"]
max_file_size = "20M"
[hashing]
max_file_bytes = "512M"
max_total_bytes = "2G"
[archive]
max_entries = 500
max_ratio = 50
max_seconds = 30
[rules.severity]
BQ005 = "error"
BQ008 = "off"
BQ203 = "info"
"""
    )
    c = loaded.scan
    assert (c.max_entries, c.max_depth) == (5000, 20)
    assert c.required == ("README.md", "**/LICENSE*") and c.allowed == ("*.md", "docs/**")
    assert c.max_file_size == 20 * 1024**2
    assert (c.hash_max_bytes, c.hash_total_bytes) == (512 * 1024**2, 2 * 1024**3)
    assert (c.zip_limits.max_entries, c.zip_limits.max_ratio) == (500, 50)
    assert c.zip_limits.max_seconds == 30.0
    assert c.severities == (("BQ005", "error"), ("BQ008", "off"), ("BQ203", "info"))
    assert loaded.fail_on == "warning" and loaded.require_complete is True


# -- strictness: unknown keys, wrong types, missing version ---------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "",  # no schema_version
        "schema_version = 2\n",
        'schema_version = "1"\n',
        "schema_version = true\n",
        "schema_version = 1.0\n",
        V1 + "surprise = 1\n",
        V1 + "[scan]\nmax_entry = 5\n",
        V1 + "[files]\nrequire = []\n",
        V1 + "[archive]\nmax_zipbomb = 1\n",
        V1 + "[rules]\nseverities = {}\n",
        V1 + '[rules.severity]\nBQ999 = "error"\n',
        V1 + '[rules.severity]\nBQ001 = "fatal"\n',
        V1 + "[rules.severity]\nBQ001 = 3\n",
        V1 + '[manifest]\nname = "x"\n',
        V1 + "scan = 5\n",
        V1 + "[scan]\nmax_entries = true\n",
        V1 + "[scan]\nmax_entries = 1.5\n",
        V1 + '[scan]\nmax_entries = "10"\n',
        V1 + '[scan]\nfail_on = "loud"\n',
        V1 + '[scan]\nrequire_complete = "yes"\n',
        V1 + '[files]\nrequired = "README.md"\n',
        V1 + "[files]\nrequired = [1]\n",
        V1 + '[files]\nmax_file_size = "big"\n',
        V1 + '[files]\nmax_file_size = "-5"\n',
        V1 + '[files]\nmax_file_size = "0"\n',
        V1 + "[archive]\nmax_seconds = true\n",
        V1 + '[archive]\nmax_seconds = "9"\n',
        V1 + '[manifest]\npath = ""\n',
        V1 + "[manifest]\npath = 5\n",
        "this is = = not toml",
        "schema_version = 1\nschema_version = 1\n",  # duplicate key (TOML forbids it)
        "[a]\n[a]\n",
    ],
)
def test_invalid_configuration_is_rejected(text: str) -> None:
    with pytest.raises(ConfigError):
        parse_config(text)


def test_error_messages_name_the_key_and_never_echo_unbounded_input() -> None:
    long_key = "k" * 5000
    with pytest.raises(ConfigError) as exc:
        parse_config(V1 + f"{long_key} = 1\n")
    assert len(str(exc.value)) < 200
    with pytest.raises(ConfigError, match=r"scan\.max_depth"):
        parse_config(V1 + "[scan]\nmax_depth = 0\n")


# -- ceilings: limits can be tightened freely and raised only to a ceiling ------------------------


@pytest.mark.parametrize(
    "body",
    [
        "[scan]\nmax_entries = 0\n",
        "[scan]\nmax_entries = 10000001\n",
        "[scan]\nmax_depth = 1025\n",
        "[scan]\nmax_depth = -1\n",
        "[hashing]\nmax_file_bytes = 0\n",
        '[hashing]\nmax_file_bytes = "17G"\n',
        '[hashing]\nmax_total_bytes = "65G"\n',
        "[archive]\nmax_entries = 100001\n",
        "[archive]\nmax_entries = 0\n",
        "[archive]\nmax_ratio = 10001\n",
        "[archive]\nmax_ratio = 0\n",
        "[archive]\nmax_central_directory_bytes = 67108865\n",
        '[archive]\nmax_entry_bytes = "17G"\n',
        '[archive]\nmax_total_bytes = "65G"\n',
        "[archive]\nmax_comment_bytes = 65536\n",
        "[archive]\nmax_name_bytes = 4097\n",
        "[archive]\nmax_extra_bytes = 1048577\n",
        "[archive]\nmax_seconds = 0\n",
        "[archive]\nmax_seconds = 3601\n",
        "[archive]\nmax_seconds = -5\n",
    ],
)
def test_ceilings_are_enforced(body: str) -> None:
    with pytest.raises(ConfigError):
        parse(body)


def test_every_zip_field_has_a_ceiling_and_the_defaults_are_inside_it() -> None:
    from dataclasses import fields

    for f in fields(ZipLimits):
        if f.name == "max_seconds":
            continue
        low, high = cfgmod.ZIP_CEILINGS[f.name]
        assert low <= getattr(ZipLimits(), f.name) <= high
    validate(ScanConfig())  # the built-in defaults themselves satisfy every ceiling


def test_limits_cannot_be_disabled() -> None:
    with pytest.raises(ConfigError):
        validate(ScanConfig(zip_limits=ZipLimits(max_seconds=None)))
    with pytest.raises(ConfigError):
        validate(ScanConfig(hash_total_bytes=0))
    with pytest.raises(ConfigError):
        validate(ScanConfig(max_entries=True))


def test_tightening_is_always_allowed() -> None:
    c = parse("[archive]\nmax_entries = 1\nmax_seconds = 1\nmax_ratio = 1\n[scan]\nmax_depth = 1\n")
    assert c.zip_limits.max_entries == 1 and c.max_depth == 1


def test_oversized_configuration_is_rejected() -> None:
    with pytest.raises(ConfigError, match="larger than"):
        parse_config(V1 + "# " + "x" * cfgmod.MAX_CONFIG_BYTES + "\n")


def test_deeply_nested_toml_does_not_crash() -> None:
    nested = "a = " + "[" * 5000 + "]" * 5000 + "\n"
    with pytest.raises(ConfigError):
        parse_config(V1 + nested)


# -- KL-049: pattern count, length and complexity ---------------------------------------------------


def test_pattern_limits() -> None:
    cfgmod.validate_patterns(("a",) * cfgmod.MAX_PATTERNS, "x")
    with pytest.raises(ConfigError):
        cfgmod.validate_patterns(("a",) * (cfgmod.MAX_PATTERNS + 1), "x")
    validate_pattern("a" * cfgmod.MAX_PATTERN_LENGTH, "x")
    with pytest.raises(ConfigError):
        validate_pattern("a" * (cfgmod.MAX_PATTERN_LENGTH + 1), "x")
    validate_pattern("/".join(["d"] * cfgmod.MAX_PATTERN_SEGMENTS), "x")
    with pytest.raises(ConfigError):
        validate_pattern("/".join(["d"] * (cfgmod.MAX_PATTERN_SEGMENTS + 1)), "x")
    validate_pattern("/".join(["**"] * cfgmod.MAX_PATTERN_DOUBLESTAR), "x")
    with pytest.raises(ConfigError):
        validate_pattern("/".join(["**"] * (cfgmod.MAX_PATTERN_DOUBLESTAR + 1)), "x")
    validate_pattern("*" * cfgmod.MAX_PATTERN_WILDCARDS, "x")
    with pytest.raises(ConfigError):
        validate_pattern("*" * (cfgmod.MAX_PATTERN_WILDCARDS + 1), "x")
    with pytest.raises(ConfigError):
        validate_pattern("a\x00b", "x")
    with pytest.raises(ConfigError):
        validate_pattern("/", "x")


def test_total_pattern_segments_are_bounded() -> None:
    many = tuple("/".join(["d"] * 16) for _ in range(40))  # 640 segments > 512
    with pytest.raises(ConfigError, match="in total"):
        validate(ScanConfig(required=many))


def test_pattern_limits_bound_the_worst_case_matching_time() -> None:
    """A maximally hostile accepted pattern still matches a deep adversarial path quickly."""
    import time

    pattern = "/".join(["**"] * cfgmod.MAX_PATTERN_DOUBLESTAR + ["*a*a*a*a*a*a*a*b"] * 12)
    validate_pattern(pattern, "x")
    path = "/".join(["a" * 50] * 200)
    started = time.perf_counter()
    for _ in range(20):
        glob_match(pattern, path)
    assert time.perf_counter() - started < 2.0


@given(
    st.lists(st.text(alphabet="ab*?[]/.-", max_size=300), max_size=200),
)
@settings(max_examples=200, suppress_health_check=[HealthCheck.too_slow], deadline=None)
def test_pattern_validation_never_raises_anything_but_configerror(patterns: list[str]) -> None:
    try:
        cfgmod.validate_patterns(tuple(patterns), "p")
    except ConfigError:
        return
    for p in patterns:  # accepted patterns are always cheap to compile and match
        glob_match(p, "a/b/c.txt")


# -- protected rules -----------------------------------------------------------------------------


@pytest.mark.parametrize("rule", sorted(cfgmod.PROTECTED_RULES))
def test_safety_rules_can_be_regraded_but_not_disabled(rule: str) -> None:
    with pytest.raises(ConfigError, match="not disabled"):
        parse(f'[rules.severity]\n{rule} = "off"\n')
    assert parse(f'[rules.severity]\n{rule} = "info"\n').severities == ((rule, "info"),)


def test_disabled_rule_is_reported_and_silences_its_findings(tmp_path: Path) -> None:
    make_tree(tmp_path / "p", {"a": b"", "b": b"x"})
    cfg = tmp_path / "c.toml"
    cfg.write_text(V1 + '[rules.severity]\nBQ001 = "off"\nBQ002 = "error"\n', encoding="utf-8")
    from bookish_qa.scanner import scan_directory

    loaded = load_config(str(cfg))
    result = scan_directory(tmp_path / "p", loaded.scan)
    assert not [f for f in result.findings if f.rule_id == "BQ001"]
    assert result.disabled_rules == ("BQ001",)
    from bookish_qa.reporting.text import render_text

    assert "Rules disabled by configuration: BQ001" in render_text(result, None)


def test_severity_override_changes_the_gate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    make_tree(tmp_path / "p", {"a": b""})  # BQ001 warning
    cfg = tmp_path / "c.toml"
    cfg.write_text(V1 + '[rules.severity]\nBQ001 = "error"\n', encoding="utf-8")
    assert main(["scan", str(tmp_path / "p")]) == 0
    assert main(["scan", str(tmp_path / "p"), "--config", str(cfg)]) == 1
    assert "ERROR    BQ001" in capsys.readouterr().out


# -- file loading: contained, bounded, never discovered ------------------------------------------


def test_missing_config_file_is_a_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_config(str(tmp_path / "nope.toml"))


def test_config_must_be_utf8_and_small(tmp_path: Path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_bytes(b"schema_version = 1\n# \xff\xfe\n")
    with pytest.raises(ConfigError, match="UTF-8"):
        load_config(str(bad))
    big = tmp_path / "big.toml"
    big.write_bytes(b"schema_version = 1\n" + b"#" * (cfgmod.MAX_CONFIG_BYTES + 10))
    with pytest.raises(ConfigError, match="larger"):
        load_config(str(big))
    bom = tmp_path / "bom.toml"
    bom.write_bytes(b"\xef\xbb\xbfschema_version = 1\n")
    with pytest.raises(ConfigError):
        load_config(str(bom))


def test_symlinked_config_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "real.toml"
    real.write_text(V1, encoding="utf-8")
    make_symlink(tmp_path / "link.toml", real)
    with pytest.raises(ConfigError, match="not a link"):
        load_config(str(tmp_path / "link.toml"))


def test_config_directory_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_config(str(tmp_path))


def test_relative_manifest_path_resolves_against_the_config_directory(tmp_path: Path) -> None:
    (tmp_path / "c.toml").write_text(
        V1 + '[manifest]\npath = "m/manifest.json"\n', encoding="utf-8"
    )
    loaded = load_config(str(tmp_path / "c.toml"))
    assert loaded.scan.manifest_path is not None
    assert Path(loaded.scan.manifest_path) == tmp_path / "m" / "manifest.json"


def test_config_is_never_discovered_inside_the_scanned_tree(tmp_path: Path) -> None:
    """A bookish-qa.toml shipped inside a product must not change how that product is judged."""
    make_tree(
        tmp_path, {"a": b"", "bookish-qa.toml": (V1 + '[rules.severity]\nBQ001 = "off"\n').encode()}
    )
    from bookish_qa.scanner import scan_directory

    result = scan_directory(tmp_path)
    assert any(f.rule_id == "BQ001" for f in result.findings)
    assert result.disabled_rules == ()


# -- CLI precedence and exit codes ---------------------------------------------------------------


def test_cli_invalid_config_exits_2(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = tmp_path / "c.toml"
    bad.write_text(V1 + "[scan]\nmax_entries = 0\n", encoding="utf-8")
    assert main(["scan", str(tmp_path), "--config", str(bad)]) == 2
    err = capsys.readouterr().err
    assert "invalid configuration" in err and "max_entries" in err and str(tmp_path) not in err


def test_cli_flags_override_the_config_file(tmp_path: Path) -> None:
    make_tree(tmp_path / "p", {"a.txt": b"x"})
    c = tmp_path / "c.toml"
    c.write_text(
        V1 + '[files]\nrequired = ["MISSING.md"]\n[scan]\nfail_on = "never"\n', encoding="utf-8"
    )
    assert main(["scan", str(tmp_path / "p"), "--config", str(c)]) == 0  # fail_on never
    assert main(["scan", str(tmp_path / "p"), "--config", str(c), "--fail-on", "error"]) == 1
    # a command-line --require replaces the file's list
    assert (
        main(
            [
                "scan",
                str(tmp_path / "p"),
                "--config",
                str(c),
                "--fail-on",
                "error",
                "--require",
                "a.txt",
            ]
        )
        == 0
    )


def test_cli_require_complete_can_be_set_or_cleared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from bookish_qa import hashing

    make_tree(tmp_path / "p", {"a": b"x" * 9, "b": b"x" * 9})

    def fail(*_a: object, **_k: object) -> str:
        raise OSError("io")

    monkeypatch.setattr(hashing, "sha256_contained", fail)
    c = tmp_path / "c.toml"
    c.write_text(V1 + "[scan]\nrequire_complete = true\n", encoding="utf-8")
    assert main(["scan", str(tmp_path / "p"), "--config", str(c)]) == 1
    assert main(["scan", str(tmp_path / "p"), "--config", str(c), "--no-require-complete"]) == 0


def test_cli_ceilings_apply_to_flags_too(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["scan", str(tmp_path), "--require", "*" * 20]) == 2
    assert "invalid configuration" in capsys.readouterr().err
    assert main(["scan", str(tmp_path), "--max-file-size", "2000000G"]) == 2


@given(
    st.dictionaries(
        st.text(max_size=12),
        st.one_of(st.integers(), st.text(max_size=8), st.booleans()),
        max_size=6,
    )
)
@settings(max_examples=150, deadline=None)
def test_arbitrary_top_level_tables_never_crash_the_parser(data: dict[str, object]) -> None:
    import json

    # Render as (possibly invalid) TOML-ish text; the contract is only ConfigError or success.
    lines = [V1] + [f"{json.dumps(k)} = {json.dumps(v)}" for k, v in data.items()]
    with contextlib.suppress(ConfigError):
        parse_config("\n".join(lines))


# -- the ceilings themselves are accepted (boundary is inclusive) ---------------------------------


@pytest.mark.parametrize(
    "body",
    [
        "[scan]\nmax_entries = 10000000\n",
        "[scan]\nmax_entries = 1\n",
        "[scan]\nmax_depth = 1024\n",
        '[hashing]\nmax_file_bytes = "16G"\n',
        '[hashing]\nmax_total_bytes = "64G"\n',
        "[archive]\nmax_entries = 100000\n",
        "[archive]\nmax_ratio = 10000\n",
        "[archive]\nmax_central_directory_bytes = 67108864\n",
        "[archive]\nmax_comment_bytes = 65535\n",
        "[archive]\nmax_name_bytes = 4096\n",
        "[archive]\nmax_extra_bytes = 1048576\n",
        "[archive]\nmax_seconds = 3600\n",
        "[archive]\nmax_seconds = 1\n",
    ],
)
def test_values_exactly_at_the_ceiling_are_accepted(body: str) -> None:
    parse(body)
