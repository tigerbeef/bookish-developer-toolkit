"""Property-based and fuzz tests: hostile bytes must never crash or exhaust the scanner."""

from __future__ import annotations

from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from bookish_qa.config import ScanConfig, ZipLimits
from bookish_qa.errors import InputError
from bookish_qa.models import Severity
from bookish_qa.reporting import render_text
from bookish_qa.scanner import scan_zip

from .zipbuilder import Member, build_zip

LIMITS = ZipLimits(
    max_entries=50,
    max_central_directory_bytes=64 * 1024,
    max_comment_bytes=256,
    max_name_bytes=256,
    max_extra_bytes=256,
    max_entry_bytes=1_000_000,
    max_total_bytes=2_000_000,
    ratio_min_bytes=4096,
)
CFG = ScanConfig(zip_limits=LIMITS)
FUZZ = settings(
    max_examples=150,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)

SEED = build_zip(
    [
        Member("docs/", b"", method=0),
        Member("docs/a.txt", b"hello world " * 40),
        Member("b.bin", bytes(range(256)) * 8, method=0),
        Member("z.zip", b"PK\x03\x04" + b"\x00" * 30),
        Member("/abs", b"x"),
    ]
)


def _scan_bytes(tmp_path: Path, data: bytes) -> str | None:
    """Scan; return rendered text, or None when the input was rejected as not-a-zip."""
    p = tmp_path / "f.zip"
    p.write_bytes(data)
    try:
        result = scan_zip(p, CFG)
    except InputError:
        return None
    text = render_text(result, Severity.ERROR)
    assert str(tmp_path) not in text
    assert all(ch.isprintable() or ch == "\n" for ch in text)
    return text


@FUZZ
@given(st.binary(max_size=2000))
def test_random_bytes_never_crash(tmp_path: Path, data: bytes) -> None:
    _scan_bytes(tmp_path, data)


@FUZZ
@given(st.binary(max_size=2000))
def test_random_bytes_with_zip_magic_never_crash(tmp_path: Path, data: bytes) -> None:
    _scan_bytes(tmp_path, b"PK\x03\x04" + data)
    _scan_bytes(tmp_path, b"PK\x03\x04" + data + b"PK\x05\x06" + b"\x00" * 18)


@FUZZ
@given(
    st.lists(st.tuples(st.integers(0, len(SEED) - 1), st.integers(0, 255)), min_size=1, max_size=12)
)
def test_mutated_valid_archives_never_crash(tmp_path: Path, edits: list[tuple[int, int]]) -> None:
    data = bytearray(SEED)
    for pos, value in edits:
        data[pos] = value
    _scan_bytes(tmp_path, bytes(data))


@FUZZ
@given(st.integers(0, len(SEED)))
def test_every_truncation_is_handled(tmp_path: Path, cut: int) -> None:
    _scan_bytes(tmp_path, SEED[:cut])


@FUZZ
@given(st.text(max_size=40), st.binary(max_size=64))
def test_arbitrary_names_are_reported_safely(tmp_path: Path, name: str, payload: bytes) -> None:
    try:
        data = build_zip([Member(name, payload)])
    except UnicodeEncodeError:
        return  # lone surrogates cannot be encoded as UTF-8; not a representable name
    _scan_bytes(tmp_path, data)


@FUZZ
@given(st.lists(st.binary(max_size=300), min_size=0, max_size=8))
def test_scan_is_deterministic(tmp_path: Path, blobs: list[bytes]) -> None:
    data = build_zip([Member(f"f{i}.bin", b, method=i % 2 * 8) for i, b in enumerate(blobs)])
    assert _scan_bytes(tmp_path, data) == _scan_bytes(tmp_path, data)


@FUZZ
@given(st.lists(st.binary(max_size=300), min_size=1, max_size=8))
def test_well_formed_archives_are_clean(tmp_path: Path, blobs: list[bytes]) -> None:
    data = build_zip([Member(f"dir/f{i}.dat", b, method=i % 2 * 8) for i, b in enumerate(blobs)])
    text = _scan_bytes(tmp_path, data)
    assert text is not None
    assert "ERROR" not in text


@pytest.mark.parametrize("seed", range(4))
def test_streamed_bytes_never_exceed_the_cap(tmp_path: Path, seed: int) -> None:
    """Whatever the header claims, bytes produced never exceed the configured ceilings."""
    declared = [0, 1, 10**6, 2**32 - 1][seed]
    lim = ZipLimits(max_entry_bytes=200_000, max_total_bytes=300_000, ratio_min_bytes=10**9)
    m = Member("x", b"\x00" * 3_000_000, declared_size=declared)
    p = tmp_path / "f.zip"
    p.write_bytes(build_zip([m]))
    result = scan_zip(p, ScanConfig(zip_limits=lim))
    facts = result.inventory.entries[0].archive
    assert facts is not None
    assert (facts.actual_size or 0) <= 200_000 + 65_536
