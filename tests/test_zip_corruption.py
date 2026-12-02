"""Byte-level corruptions of a valid archive: each must become a finding, never a crash."""

from __future__ import annotations

import struct
from collections.abc import Callable
from pathlib import Path

import pytest

from bookish_qa.errors import InputError
from bookish_qa.scanner import scan_zip

from .zipbuilder import Member, build_zip, deflate


def _base() -> bytearray:
    return bytearray(build_zip([Member("a.txt", b"hello world" * 20), Member("b.txt", b"x" * 50)]))


def _cd(data: bytearray) -> int:
    return data.find(b"PK\x01\x02")


def _eocd(data: bytearray) -> int:
    return data.rfind(b"PK\x05\x06")


def _z64() -> bytearray:
    return bytearray(build_zip([Member("a", b"x", zip64=True)], zip64_eocd=True))


def _break_cd_signature(d: bytearray) -> None:
    d[_cd(d)] = 0x58


def _cd_name_too_long(d: bytearray) -> None:
    struct.pack_into("<H", d, _cd(d) + 28, 60)  # name length runs into the next record


def _cd_comment_too_long(d: bytearray) -> None:
    struct.pack_into("<H", d, _cd(d) + 32, 5000)


def _local_signature(d: bytearray) -> None:
    d[0] = 0x58


def _local_offset_far(d: bytearray) -> None:
    struct.pack_into("<I", d, _cd(d) + 42, 10**6)


def _comment_len_wrong(d: bytearray) -> None:
    struct.pack_into("<H", d, _eocd(d) + 20, 7)


def _z64_locator_disk(d: bytearray) -> None:
    struct.pack_into("<I", d, d.rfind(b"PK\x06\x07") + 4, 3)


def _z64_record_offset(d: bytearray) -> None:
    struct.pack_into("<Q", d, d.rfind(b"PK\x06\x07") + 8, 10**9)


def _z64_record_signature(d: bytearray) -> None:
    d[d.rfind(b"PK\x06\x06")] = 0x58


CORRUPTIONS: list[tuple[str, Callable[[bytearray], None], bool]] = [
    ("cd-signature", _break_cd_signature, False),
    ("cd-name-length", _cd_name_too_long, False),
    ("cd-comment-length", _cd_comment_too_long, False),
    ("local-signature", _local_signature, False),
    ("local-offset", _local_offset_far, False),
    ("eocd-comment-length", _comment_len_wrong, False),
]
Z64_CORRUPTIONS = [_z64_locator_disk, _z64_record_offset, _z64_record_signature]


@pytest.mark.parametrize(("label", "patch", "_"), CORRUPTIONS)
def test_corruption_becomes_bq108(
    tmp_path: Path, label: str, patch: Callable[[bytearray], None], _: bool
) -> None:
    data = _base()
    patch(data)
    p = tmp_path / "c.zip"
    p.write_bytes(bytes(data))
    result = scan_zip(p)
    assert "BQ108" in {f.rule_id for f in result.findings}, label


@pytest.mark.parametrize("patch", Z64_CORRUPTIONS)
def test_zip64_corruptions(tmp_path: Path, patch: Callable[[bytearray], None]) -> None:
    data = _z64()
    patch(data)
    p = tmp_path / "c.zip"
    p.write_bytes(bytes(data))
    assert "BQ108" in {f.rule_id for f in scan_zip(p).findings}


def test_compressed_size_shorter_than_stream(tmp_path: Path) -> None:
    payload = bytes(range(256)) * 40
    comp = deflate(payload)
    m = Member("a", payload, raw_compressed=comp[:-30])
    p = tmp_path / "c.zip"
    p.write_bytes(build_zip([m]))
    assert "BQ104" in {f.rule_id for f in scan_zip(p).findings}


def test_compressed_region_longer_than_stream(tmp_path: Path) -> None:
    payload = b"abc" * 100
    m = Member("a", payload, raw_compressed=deflate(payload) + b"GARBAGE-AFTER-STREAM")
    p = tmp_path / "c.zip"
    p.write_bytes(build_zip([m]))
    assert "BQ104" in {f.rule_id for f in scan_zip(p).findings}


def test_non_zip_with_pk_header_only(tmp_path: Path) -> None:
    p = tmp_path / "c.zip"
    p.write_bytes(b"PK\x03\x04" + b"\x00" * 10)
    assert "BQ108" in {f.rule_id for f in scan_zip(p).findings}


def test_unreadable_path_is_input_error(tmp_path: Path) -> None:
    with pytest.raises(InputError):
        scan_zip(tmp_path)  # a directory cannot be opened as a regular file on any platform
