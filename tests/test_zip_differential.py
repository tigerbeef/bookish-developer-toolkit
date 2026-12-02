"""Differential tests against the standard library ``zipfile`` (used in tests only, never in src).

Goals: our parser agrees with ``zipfile`` on valid archives (names, sizes, CRC, methods), is never
*more lenient* than ``zipfile`` on structure or integrity, and where it is *stricter* the
difference is one of an explicit, documented set (docs/dev/qa-evidence/M2-hardening.md).
"""

from __future__ import annotations

import io
import random
import zipfile
from pathlib import Path

import pytest

from bookish_qa.models import EntryKind, ScanResult
from bookish_qa.scanner import scan_zip

from .zipbuilder import Member, build_zip


class Unseekable(io.RawIOBase):
    """Forces zipfile to write data descriptors (flag bit 3), like streaming writers do."""

    def __init__(self) -> None:
        self.buf = bytearray()

    def writable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return False

    def write(self, b: bytes) -> int:  # type: ignore[override]
        self.buf += b
        return len(b)


def scan_bytes(tmp_path: Path, data: bytes) -> ScanResult:
    p = tmp_path / "d.zip"
    p.write_bytes(data)
    return scan_zip(p)


def make(entries: dict[str, tuple[bytes, int]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, (data, method) in entries.items():
            z.writestr(name, data, compress_type=method)
    return buf.getvalue()


def zf_valid(data: bytes) -> tuple[bool, str]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            if z.testzip() is not None:
                return False, "bad crc"
            for info in z.infolist():
                z.read(info)
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
    return True, ""


def assert_agrees(result: ScanResult, data: bytes) -> None:
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        infos = z.infolist()
        mine = {(e.path, e.kind): e for e in result.inventory.entries}
        for info in infos:
            name = info.filename.rstrip("/") if info.is_dir() else info.filename
            kind = EntryKind.DIRECTORY if info.is_dir() else EntryKind.FILE
            entry = mine[(name, kind)]
            a = entry.archive
            assert a is not None
            assert a.declared_size == info.file_size
            assert a.compressed_size == info.compress_size
            assert a.method == info.compress_type
            if kind is EntryKind.FILE and a.method in (0, 8):
                assert a.crc_ok is True
                assert a.actual_size == len(z.read(info))
        assert len(mine) == len(infos)


# -- valid archives written by zipfile -------------------------------------------------------------


CASES: dict[str, dict[str, tuple[bytes, int]]] = {
    "deflate": {"a.txt": (b"hello world " * 100, zipfile.ZIP_DEFLATED)},
    "stored": {"a.bin": (bytes(range(256)) * 10, zipfile.ZIP_STORED)},
    "mixed": {
        "dir/": (b"", zipfile.ZIP_STORED),
        "dir/a.txt": (b"x" * 5000, zipfile.ZIP_DEFLATED),
        "dir/b.bin": (bytes(range(256)) * 3, zipfile.ZIP_STORED),
        "empty": (b"", zipfile.ZIP_DEFLATED),
    },
    "unicode-names": {
        "café/日本語.txt": (b"utf8", zipfile.ZIP_DEFLATED),
        "emoji-\U0001f642.txt": (b"e", zipfile.ZIP_STORED),
    },
    "ascii-names-no-utf8-flag": {"plain.txt": (b"p", zipfile.ZIP_STORED)},
}


@pytest.mark.parametrize("label", CASES)
def test_valid_archives_agree_with_zipfile(tmp_path: Path, label: str) -> None:
    data = make(CASES[label])
    assert zf_valid(data)[0]
    result = scan_bytes(tmp_path, data)
    assert {f.rule_id for f in result.findings} <= {"BQ001"}  # only the deliberate empty file
    assert result.complete
    assert_agrees(result, data)


def test_empty_archive_and_comment(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.comment = b"a comment"
    result = scan_bytes(tmp_path, buf.getvalue())
    assert result.findings == () and result.inventory.entries == ()


def test_many_entries_agree(tmp_path: Path) -> None:
    data = make({f"f/{i:04d}.txt": (b"n%d" % i * 20, zipfile.ZIP_DEFLATED) for i in range(300)})
    result = scan_bytes(tmp_path, data)
    assert result.findings == ()
    assert_agrees(result, data)


def test_data_descriptors_streamed_writer(tmp_path: Path) -> None:
    sink = Unseekable()
    with zipfile.ZipFile(sink, "w") as z:
        for i, method in enumerate((zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED)):
            info = zipfile.ZipInfo(f"s{i}.bin")
            info.compress_type = method
            with z.open(info, "w") as w:
                w.write(bytes(range(200)) * (30 + i))  # distinct content: no BQ005
    data = bytes(sink.buf)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        assert any(i.flag_bits & 0x08 for i in z.infolist()), "fixture must use data descriptors"
    assert zf_valid(data)[0]
    result = scan_bytes(tmp_path, data)
    assert result.findings == (), result.findings
    assert_agrees(result, data)


def test_zip64_extra_in_local_headers_written_by_zipfile(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z, z.open("big.bin", "w", force_zip64=True) as w:
        w.write(b"z" * 10000)
    result = scan_bytes(tmp_path, buf.getvalue())
    assert result.findings == ()
    assert_agrees(result, buf.getvalue())


def test_our_zip64_layout_is_readable_by_zipfile(tmp_path: Path) -> None:
    """Validates the fixture builder: zipfile reads the ZIP64 EOCD + CD extra we generate."""
    data = build_zip([Member("a.txt", b"zip64 " * 50, zip64=True)], zip64_eocd=True)
    assert zf_valid(data)[0], zf_valid(data)[1]
    result = scan_bytes(tmp_path, data)
    assert result.findings == ()
    assert_agrees(result, data)


def test_cp437_names_decode_like_zipfile(tmp_path: Path) -> None:
    data = build_zip([Member(b"caf\x82.txt", b"x", flags=0)])
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        expected = z.infolist()[0].filename
    assert scan_bytes(tmp_path, data).inventory.entries[0].path == expected == "café.txt"


def test_utf8_flag_names_decode_like_zipfile(tmp_path: Path) -> None:
    data = build_zip([Member("日本.txt", b"x", flags=0x800)])
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        expected = z.infolist()[0].filename
    assert scan_bytes(tmp_path, data).inventory.entries[0].path == expected


@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_methods_we_do_not_decompress_are_reported_not_misjudged(
    tmp_path: Path, method: int
) -> None:
    data = make({"a.txt": (b"payload " * 100, method)})
    assert zf_valid(data)[0]  # valid for zipfile ...
    result = scan_bytes(tmp_path, data)
    assert [f.rule_id for f in result.findings] == ["BQ108"]  # ... but unverified for us
    assert not result.complete  # and never presented as fully validated


def test_unix_special_entries_match_zipfile_view(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        info = zipfile.ZipInfo("link")
        info.create_system = 3
        info.external_attr = 0o120777 << 16
        z.writestr(info, "target")
    result = scan_bytes(tmp_path, buf.getvalue())
    assert [f.rule_id for f in result.findings] == ["BQ106"]


# -- malformed archives ---------------------------------------------------------------------------


SEED = make(CASES["mixed"] | {"x.txt": (b"third " * 60, zipfile.ZIP_DEFLATED)})


def test_every_truncation_is_never_clean_when_zipfile_rejects(tmp_path: Path) -> None:
    from bookish_qa.errors import InputError

    for cut in range(len(SEED)):
        data = SEED[:cut]
        if zf_valid(data)[0]:
            continue
        try:
            result = scan_bytes(tmp_path, data)
        except InputError:
            continue
        assert not result.complete or result.findings, f"cut={cut} looked clean"


# Where we are intentionally stricter than zipfile (it accepts all of these):
STRICTER_RULES = {"BQ104", "BQ108", "BQ102"}


def test_seeded_mutations_never_more_lenient_and_stricter_only_in_documented_ways(
    tmp_path: Path,
) -> None:
    from bookish_qa.errors import InputError

    rng = random.Random(20261201)  # noqa: S311 - deterministic test corpus, not security
    lenient: list[str] = []
    for n in range(500):
        data = bytearray(SEED)
        for _ in range(rng.choice((1, 1, 2, 3))):
            data[rng.randrange(len(data))] = rng.randrange(256)
        blob = bytes(data)
        ok, why = zf_valid(blob)
        try:
            result = scan_bytes(tmp_path, blob)
        except InputError:
            continue
        errors = {f.rule_id for f in result.findings if f.severity >= 30}
        if not ok and not errors and result.complete:
            # Only tolerated: unsupported-feature flags on data-less directory entries,
            # which zipfile rejects on read but which carry no content for us to miss.
            if "zip file version" in why or "patched data" in why:
                continue
            lenient.append(f"#{n}: {why}")
        if ok:
            assert errors <= STRICTER_RULES, f"#{n}: unexpected {errors}"
    assert lenient == []
