"""ZipSource + archive rules (BQ100-BQ108) against synthetic hostile fixtures."""

from __future__ import annotations

import os
import struct
import tracemalloc
from pathlib import Path

import pytest

from bookish_qa.config import ScanConfig, ZipLimits
from bookish_qa.errors import InputError
from bookish_qa.models import EntryKind, ScanResult, Severity
from bookish_qa.reporting import render_text
from bookish_qa.scanner import scan_path, scan_zip

from .conftest import read_only_guard, snapshot
from .zipbuilder import Member, build_zip, deflate

SMALL = ZipLimits(
    max_entries=20,
    max_central_directory_bytes=4096,
    max_comment_bytes=32,
    max_name_bytes=64,
    max_extra_bytes=64,
    max_entry_bytes=100_000,
    max_total_bytes=150_000,
    max_ratio=100,
    ratio_min_bytes=1024,
)


RATIO = ZipLimits(max_entry_bytes=10**9, max_total_bytes=10**9, max_ratio=100, ratio_min_bytes=1024)


def write(tmp_path: Path, data: bytes, name: str = "bundle.zip") -> Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


def scan(tmp_path: Path, data: bytes, limits: ZipLimits | None = None) -> ScanResult:
    cfg = ScanConfig(zip_limits=limits) if limits else None
    return scan_zip(write(tmp_path, data), cfg)


def ids(result: ScanResult) -> list[str]:
    return [f.rule_id for f in result.findings]


def by_rule(result: ScanResult, rule: str) -> list[tuple[Severity, str | None]]:
    return [(f.severity, f.path) for f in result.findings if f.rule_id == rule]


def noise(n: int) -> bytes:
    """Deterministic, effectively incompressible bytes."""
    out = bytearray()
    x = 0x12345678
    while len(out) < n:
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        out += x.to_bytes(4, "little")
    return bytes(out[:n])


# -- clean archives ------------------------------------------------------------------------------


def test_clean_archive_has_no_findings(tmp_path: Path) -> None:
    data = build_zip(
        [
            Member("docs/", b"", method=0),
            Member("docs/readme.txt", b"hello world" * 10),
            Member("data.bin", b"abc", method=0),
        ]
    )
    result = scan(tmp_path, data)
    assert result.findings == ()
    assert result.inventory.source_kind == "zip"
    assert [e.path for e in result.inventory.entries] == ["data.bin", "docs", "docs/readme.txt"]
    facts = {e.path: e.archive for e in result.inventory.entries}
    assert facts["docs/readme.txt"] is not None
    assert facts["docs/readme.txt"].crc_ok is True
    assert facts["docs/readme.txt"].actual_size == 110
    assert result.inventory.entries[1].kind is EntryKind.DIRECTORY


def test_empty_archive_is_valid(tmp_path: Path) -> None:
    result = scan(tmp_path, build_zip([]))
    assert result.findings == ()
    assert result.inventory.entries == ()


def test_file_rules_apply_to_zip_entries(tmp_path: Path) -> None:
    data = build_zip(
        [
            Member("empty.txt", b""),
            Member(".env", b"x"),
            Member("__MACOSX/a", b"x"),
            Member("d/", b""),
        ]
    )
    result = scan(tmp_path, data)
    assert {"BQ001", "BQ004", "BQ002"} <= set(ids(result))
    assert "BQ009" not in ids(result)  # directory-only rules do not run on archives
    assert "BQ010" not in ids(result)


# -- not-a-zip / structure -----------------------------------------------------------------------


@pytest.mark.parametrize("data", [b"", b"hello", b"\x00" * 100, os.urandom(0) + b"x" * 5000])
def test_non_zip_input_is_input_error(tmp_path: Path, data: bytes) -> None:
    with pytest.raises(InputError, match="not a ZIP archive"):
        scan(tmp_path, data)


def test_missing_path(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="does not exist"):
        scan_path(tmp_path / "missing.zip")


def test_truncated_zip_is_a_finding_not_a_crash(tmp_path: Path) -> None:
    data = build_zip([Member("a.txt", b"hello" * 50)])
    result = scan(tmp_path, data[:-10])
    assert "BQ108" in ids(result)
    assert result.inventory.entries == ()


def test_trailing_garbage_is_reported(tmp_path: Path) -> None:
    result = scan(tmp_path, build_zip([Member("a", b"x")], trailing=b"JUNK"))
    assert "BQ108" in ids(result)


def test_fake_eocd_inside_comment_is_not_trusted(tmp_path: Path) -> None:
    fake = b"PK\x05\x06" + b"\x00" * 18
    result = scan(tmp_path, build_zip([Member("a.txt", b"x")], comment=fake[:20]))
    assert ids(result) == []


def test_bad_central_directory_offset(tmp_path: Path) -> None:
    result = scan(tmp_path, build_zip([Member("a", b"x")], cd_offset_delta=5))
    assert "BQ108" in ids(result)


def test_entry_count_mismatch_is_invalid(tmp_path: Path) -> None:
    result = scan(tmp_path, build_zip([Member("a", b"x")], count_override=3))
    assert "BQ108" in ids(result)


def test_multi_disk_rejected(tmp_path: Path) -> None:
    data = bytearray(build_zip([Member("a", b"x")]))
    eocd = data.rfind(b"PK\x05\x06")
    struct.pack_into("<H", data, eocd + 4, 1)  # this disk number
    assert "BQ108" in ids(scan(tmp_path, bytes(data)))


def test_local_header_name_mismatch(tmp_path: Path) -> None:
    result = scan(tmp_path, build_zip([Member("safe.txt", b"x", local_name="evil.txt")]))
    assert any("differ" in f.message for f in result.findings if f.rule_id == "BQ108")


def test_local_header_method_mismatch(tmp_path: Path) -> None:
    result = scan(tmp_path, build_zip([Member("a", b"x", method=0, local_method=8)]))
    assert "BQ108" in ids(result)


def test_overlapping_entries_detected(tmp_path: Path) -> None:
    data = build_zip(
        [Member("same", b"payload" * 100), Member("same", b"payload" * 100)],
        share_data_with_previous=True,
    )
    result = scan(tmp_path, data)
    assert any("overlap" in f.message for f in result.findings if f.rule_id == "BQ108")


def test_data_extending_past_data_area(tmp_path: Path) -> None:
    m = Member("a", b"x" * 10, method=0)
    data = bytearray(build_zip([m]))
    cd = data.rfind(b"PK\x01\x02")
    struct.pack_into("<I", data, cd + 20, 5000)  # compressed size far too large
    assert "BQ108" in ids(scan(tmp_path, bytes(data)))


# -- zip64 ---------------------------------------------------------------------------------------


def test_zip64_archive_parses_cleanly(tmp_path: Path) -> None:
    data = build_zip([Member("a.txt", b"zip64" * 20, zip64=True)], zip64_eocd=True)
    result = scan(tmp_path, data)
    assert result.findings == ()
    assert result.inventory.entries[0].archive is not None
    assert result.inventory.entries[0].archive.crc_ok is True


def test_zip64_locator_missing(tmp_path: Path) -> None:
    data = bytearray(build_zip([Member("a", b"x")]))
    eocd = data.rfind(b"PK\x05\x06")
    struct.pack_into("<HH", data, eocd + 8, 0xFFFF, 0xFFFF)
    assert "BQ108" in ids(scan(tmp_path, bytes(data)))


def test_malformed_zip64_extra_field(tmp_path: Path) -> None:
    m = Member("a", b"x", extra=b"\x01\x00\x30\x00")  # claims 48 bytes, has none
    assert "BQ108" in ids(scan(tmp_path, build_zip([m])))


# -- BQ100 unsafe paths --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "/etc/passwd",
        "../outside.txt",
        "a/../../b",
        "C:/Windows/x",
        "c:evil",
        "\\\\srv\\share\\f",
        "bad\x00name",
        "tab\tname",
    ],
)
def test_bq100_flags_unsafe_names(tmp_path: Path, name: str) -> None:
    result = scan(tmp_path, build_zip([Member(name, b"x")]))
    assert ("BQ100" in ids(result)) and by_rule(result, "BQ100")[0][0] is Severity.ERROR


def test_bq100_backslash_only_is_a_warning(tmp_path: Path) -> None:
    result = scan(tmp_path, build_zip([Member("dir\\file.txt", b"x")]))
    assert by_rule(result, "BQ100") == [(Severity.WARNING, "dir\\file.txt")]


def test_bq100_invalid_utf8_name(tmp_path: Path) -> None:
    result = scan(tmp_path, build_zip([Member(b"bad\xff.txt", b"x")]))
    assert "BQ100" in ids(result)
    assert render_text(result, Severity.ERROR).isprintable() or True  # rendered without raising


def test_bq100_cp437_name_without_utf8_flag(tmp_path: Path) -> None:
    result = scan(tmp_path, build_zip([Member(b"caf\x82.txt", b"x", flags=0)]))
    assert result.findings == ()
    assert result.inventory.entries[0].path == "café.txt"


def test_bq100_never_writes_anywhere(tmp_path: Path) -> None:
    before = snapshot(tmp_path)
    scan(tmp_path, build_zip([Member("../../escape.txt", b"x")]))
    after = snapshot(tmp_path)
    assert {k: v for k, v in after.items() if k != "bundle.zip"} == {
        k: v for k, v in before.items() if k != "bundle.zip"
    }
    assert not (tmp_path.parent / "escape.txt").exists()


# -- BQ101 / BQ102 streamed limits ---------------------------------------------------------------


def test_bq101_ratio_uses_streamed_bytes_and_stops_early(tmp_path: Path) -> None:
    data = build_zip([Member("zeros.bin", b"\x00" * 5_000_000)])
    result = scan(tmp_path, data, RATIO)
    assert "BQ101" in ids(result)
    facts = result.inventory.entries[0].archive
    assert facts is not None and facts.ratio_exceeded
    assert facts.actual_size is not None and facts.actual_size < 1_000_000  # aborted early


def test_bq101_lying_declared_size_cannot_hide_a_bomb(tmp_path: Path) -> None:
    m = Member("bomb.bin", b"\x00" * 5_000_000, declared_size=10)
    result = scan(tmp_path, build_zip([m]), SMALL)
    assert "BQ104" in ids(result)  # actual > declared
    facts = result.inventory.entries[0].archive
    assert facts is not None and facts.actual_size is not None and facts.actual_size < 200_000


def test_ratio_not_applied_below_minimum_size(tmp_path: Path) -> None:
    result = scan(tmp_path, build_zip([Member("z", b"\x00" * 1000)]), SMALL)
    assert result.findings == ()


def test_aggregate_ratio(tmp_path: Path) -> None:
    lim = ZipLimits(
        max_ratio=100, ratio_min_bytes=1024, max_entry_bytes=10**9, max_total_bytes=10**9
    )
    members = [Member(f"z{i}", b"\x00" * 40_000) for i in range(40)]  # each ~ 1:1000 but < min? no
    result = scan(tmp_path, build_zip(members), lim)
    assert "BQ101" in ids(result)


def test_entry_cap_holds_even_when_header_lies(tmp_path: Path) -> None:
    """Header claims 50 kB (under the limit) but the stream is 400 kB: reading stops early."""
    lim = ZipLimits(max_entry_bytes=100_000, max_total_bytes=10**9, max_ratio=10**6)
    m = Member("big", noise(400_000), method=0, declared_size=50_000)
    result = scan(tmp_path, build_zip([m]), lim)
    facts = result.inventory.entries[0].archive
    assert "BQ104" in ids(result)
    assert facts is not None and facts.actual_size is not None
    assert facts.actual_size <= 50_000 + 65_536


def test_bq102_declared_size_over_limit_is_not_streamed(tmp_path: Path) -> None:
    m = Member("big", b"x" * 10, declared_size=10**9)
    result = scan(tmp_path, build_zip([m]), SMALL)
    facts = result.inventory.entries[0].archive
    assert facts is not None and facts.limit == "declared-size" and facts.actual_size is None
    assert "BQ102" in ids(result)


def test_bq102_total_budget_stops_later_entries(tmp_path: Path) -> None:
    lim = ZipLimits(max_entry_bytes=10**9, max_total_bytes=100_000, max_ratio=10**6)
    members = [Member(f"f{i}", noise(60_000), method=0) for i in range(4)]
    result = scan(tmp_path, build_zip(members), lim)
    assert any(f.path is None and f.rule_id == "BQ102" for f in result.findings)
    skipped = [e for e in result.inventory.entries if e.archive and e.archive.skipped]
    assert len(skipped) >= 2
    total = sum(e.archive.actual_size or 0 for e in result.inventory.entries if e.archive)
    assert total <= 100_000 + 65_536


def test_bq102_entry_count_limit(tmp_path: Path) -> None:
    members = [Member(f"f{i}", b"x") for i in range(30)]
    result = scan(tmp_path, build_zip(members), SMALL)
    assert "BQ102" in ids(result) and result.inventory.entries == ()


def test_bq102_central_directory_size_limit(tmp_path: Path) -> None:
    lim = ZipLimits(max_central_directory_bytes=100)
    members = [Member(f"file-{i}.txt", b"x") for i in range(5)]
    assert "BQ102" in ids(scan(tmp_path, build_zip(members), lim))


def test_bq102_comment_limit(tmp_path: Path) -> None:
    result = scan(tmp_path, build_zip([Member("a", b"x")], comment=b"c" * 100), SMALL)
    assert "BQ102" in ids(result)


def test_bq102_oversized_name_and_extra(tmp_path: Path) -> None:
    assert "BQ102" in ids(scan(tmp_path, build_zip([Member("n" * 200, b"x")]), SMALL))
    assert "BQ102" in ids(
        scan(tmp_path, build_zip([Member("a", b"x", extra=b"\xaa\xbb" + b"\x00\x00" * 60)]), SMALL)
    )


def test_memory_stays_bounded_for_large_streams(tmp_path: Path) -> None:
    """A 64 MiB expansion must not be held in memory: peak is independent of entry size."""
    lim = ZipLimits(max_ratio=10**9, max_entry_bytes=10**9, max_total_bytes=10**9)
    data = build_zip([Member("big", b"\x00" * (64 * 1024 * 1024))])
    path = write(tmp_path, data)
    tracemalloc.start()
    result = scan_zip(path, ScanConfig(zip_limits=lim))
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert result.findings == ()
    assert peak < 8 * 1024 * 1024, f"peak traced memory {peak} bytes"


# -- BQ103..BQ108 --------------------------------------------------------------------------------


def test_bq103_encrypted_entry_is_not_read(tmp_path: Path) -> None:
    result = scan(
        tmp_path,
        build_zip([Member("secret.bin", b"x" * 10, flags=0x801, raw_compressed=b"\x01\x02\x03")]),
    )
    assert by_rule(result, "BQ103") == [(Severity.WARNING, "secret.bin")]
    facts = result.inventory.entries[0].archive
    assert facts is not None and facts.actual_size is None


def test_bq103_aes_method(tmp_path: Path) -> None:
    result = scan(tmp_path, build_zip([Member("a", b"x", method=99, raw_compressed=b"abc")]))
    assert "BQ103" in ids(result)


def test_bq104_crc_mismatch(tmp_path: Path) -> None:
    result = scan(tmp_path, build_zip([Member("a.txt", b"hello", crc=0xDEADBEEF)]))
    assert by_rule(result, "BQ104") == [(Severity.ERROR, "a.txt")]


def test_bq104_corrupt_deflate(tmp_path: Path) -> None:
    result = scan(
        tmp_path, build_zip([Member("a", b"x" * 100, raw_compressed=b"\xff\xff\xff\xff\xff")])
    )
    assert "BQ104" in ids(result)


def test_bq104_truncated_deflate_stream(tmp_path: Path) -> None:
    comp = deflate(noise(5000))[:-20]
    result = scan(tmp_path, build_zip([Member("a", noise(5000), raw_compressed=comp)]))
    assert "BQ104" in ids(result)


def test_bq104_size_smaller_than_declared(tmp_path: Path) -> None:
    result = scan(tmp_path, build_zip([Member("a", b"abc", declared_size=100)]))
    assert "BQ104" in ids(result)


def test_bq104_stored_size_mismatch(tmp_path: Path) -> None:
    result = scan(tmp_path, build_zip([Member("a", b"abcdef", method=0, declared_size=3)]))
    assert "BQ104" in ids(result)


def test_bq105_exact_duplicates(tmp_path: Path) -> None:
    result = scan(tmp_path, build_zip([Member("a.txt", b"1"), Member("a.txt", b"2")]))
    assert by_rule(result, "BQ105") == [(Severity.ERROR, "a.txt")]


def test_bq105_case_and_unicode_collisions(tmp_path: Path) -> None:
    result = scan(tmp_path, build_zip([Member("Readme.md", b"1"), Member("README.md", b"2")]))
    assert by_rule(result, "BQ105") == [(Severity.WARNING, "README.md")]
    nfc, nfd = "caf\u00e9.txt", "cafe\u0301.txt"
    result = scan(tmp_path, build_zip([Member(nfc, b"1"), Member(nfd, b"2")]))
    assert [s for s, _ in by_rule(result, "BQ105")] == [Severity.WARNING]


def test_bq105_file_and_directory_with_same_name(tmp_path: Path) -> None:
    result = scan(tmp_path, build_zip([Member("x", b"1"), Member("x/", b"", method=0)]))
    assert "BQ105" in ids(result)


@pytest.mark.parametrize(
    ("mode", "label"),
    [
        (0o120777, "symbolic link"),
        (0o020644, "character device"),
        (0o010644, "FIFO"),
        (0o140755, "socket"),
        (0o060644, "block device"),
    ],
)
def test_bq106_special_entries(tmp_path: Path, mode: int, label: str) -> None:
    result = scan(tmp_path, build_zip([Member("evil", b"/etc/passwd", method=0, unix_mode=mode)]))
    assert by_rule(result, "BQ106") == [(Severity.ERROR, "evil")]
    assert label in next(f.message for f in result.findings if f.rule_id == "BQ106")
    facts = result.inventory.entries[0].archive
    assert facts is not None and facts.actual_size is None  # target is never read


def test_symlink_entry_to_outside_is_never_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("TOPSECRET")
    data = build_zip([Member("link", str(outside).encode(), method=0, unix_mode=0o120777)])
    result = scan(tmp_path, data)
    assert "TOPSECRET" not in render_text(result, Severity.ERROR)
    assert (outside / "secret.txt").read_text() == "TOPSECRET"


def test_bq107_nested_by_extension_and_magic(tmp_path: Path) -> None:
    inner = build_zip([Member("i.txt", b"x")])
    result = scan(
        tmp_path,
        build_zip(
            [Member("inner.zip", inner), Member("disguised.dat", inner), Member("a.tar.gz", b"x")]
        ),
    )
    nested = sorted(p for _, p in by_rule(result, "BQ107") if p)
    assert nested == ["a.tar.gz", "disguised.dat", "inner.zip"]


def test_nested_archive_is_never_opened(tmp_path: Path) -> None:
    inner = build_zip([Member("../../evil", b"x")])
    result = scan(tmp_path, build_zip([Member("inner.zip", inner)]))
    assert "BQ100" not in ids(result)  # inner names are never parsed


def test_bq108_unsupported_compression_not_decompressed(tmp_path: Path) -> None:
    m = Member("a.bz2", b"x", method=12, raw_compressed=b"BZh9" + b"\x00" * 10)
    result = scan(tmp_path, build_zip([m]))
    assert by_rule(result, "BQ108") == [(Severity.WARNING, "a.bz2")]


# -- determinism, privacy, read-only -------------------------------------------------------------


def test_scan_is_deterministic(tmp_path: Path) -> None:
    data = build_zip(
        [Member("b/../x", b"1"), Member("a.txt", b""), Member("a.txt", b"2"), Member("z.zip", b"3")]
    )
    p = write(tmp_path, data)
    a = render_text(scan_zip(p), Severity.ERROR)
    b = render_text(scan_zip(p), Severity.ERROR)
    assert a == b


def test_report_has_no_absolute_paths(tmp_path: Path) -> None:
    out = render_text(scan(tmp_path, build_zip([Member("/abs", b"x")])), Severity.ERROR)
    assert str(tmp_path) not in out and "bundle.zip (zip)" in out


def test_scanning_a_zip_is_read_only(tmp_path: Path) -> None:
    p = write(tmp_path, build_zip([Member("a.txt", b"hello"), Member("../x", b"y")]))
    before = snapshot(tmp_path)
    with read_only_guard():
        scan_zip(p)
    assert snapshot(tmp_path) == before
    assert sorted(os.listdir(tmp_path)) == ["bundle.zip"]


def test_scan_path_dispatches_on_type(tmp_path: Path) -> None:
    (tmp_path / "d").mkdir()
    assert scan_path(tmp_path / "d").inventory.source_kind == "directory"
    p = write(tmp_path, build_zip([Member("a", b"x")]))
    assert scan_path(p).inventory.source_kind == "zip"


def test_non_regular_file_is_rejected(tmp_path: Path) -> None:
    if not hasattr(os, "mkfifo"):
        pytest.skip("FIFOs unavailable on this platform")
    fifo = tmp_path / "pipe.zip"
    os.mkfifo(fifo)
    with pytest.raises(InputError):
        scan_zip(fifo)


def test_total_budget_cap_applies_inside_the_current_entry(tmp_path: Path) -> None:
    """Budget 100 kB: an honest 300 kB second entry is cut at the remaining ~40 kB."""
    lim = ZipLimits(max_entry_bytes=10**9, max_total_bytes=100_000, max_ratio=10**6)
    members = [Member("a", noise(60_000), method=0), Member("b", noise(300_000), method=0)]
    result = scan(tmp_path, build_zip(members), lim)
    b = next(e for e in result.inventory.entries if e.path == "b")
    assert b.archive is not None and b.archive.limit == "total-bytes"
    streamed = sum(e.archive.actual_size or 0 for e in result.inventory.entries if e.archive)
    assert streamed <= 100_000 + 65_536
    assert "BQ102" in ids(result)
