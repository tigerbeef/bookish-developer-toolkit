"""Synthetic ZIP fixtures built byte-by-byte so hostile structures can be expressed exactly.

Nothing here touches a real archive of anyone's; every fixture is generated during the test run.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field


@dataclass
class Member:
    name: str | bytes
    data: bytes = b""
    method: int = 8  # 0 stored, 8 deflate
    flags: int = 0x800  # UTF-8 names
    unix_mode: int | None = None  # e.g. 0o100644, 0o120777 (symlink)
    crc: int | None = None  # override (to forge a bad CRC)
    declared_size: int | None = None  # override the uncompressed size
    raw_compressed: bytes | None = None  # override the compressed bytes
    zip64: bool = False
    extra: bytes = b""
    local_name: str | bytes | None = None  # differing local-header name
    local_method: int | None = None
    made_by: int = 0x031E  # Unix, spec 3.0
    _offset: int = field(default=0, repr=False)


def deflate(data: bytes, level: int = 6) -> bytes:
    comp = zlib.compressobj(level, zlib.DEFLATED, -15)
    return comp.compress(data) + comp.flush()


def _raw_name(name: str | bytes) -> bytes:
    return name if isinstance(name, bytes) else name.encode("utf-8")


def build_zip(
    members: list[Member],
    *,
    comment: bytes = b"",
    zip64_eocd: bool = False,
    cd_offset_delta: int = 0,
    count_override: int | None = None,
    trailing: bytes = b"",
    share_data_with_previous: bool = False,
) -> bytes:
    """Assemble a ZIP. ``share_data_with_previous`` makes every entry point at the first one's data
    (the overlapping-entries / quine-style bomb layout)."""
    out = bytearray()
    first_off = 0
    first_len = 0
    comps: list[bytes] = []
    for i, m in enumerate(members):
        if m.raw_compressed is not None:
            comp = m.raw_compressed
        else:
            comp = deflate(m.data) if m.method == 8 else m.data
        comps.append(comp)
        name = _raw_name(m.local_name if m.local_name is not None else m.name)
        crc = m.crc if m.crc is not None else zlib.crc32(m.data)
        usize = m.declared_size if m.declared_size is not None else len(m.data)
        method = m.local_method if m.local_method is not None else m.method
        m._offset = len(out)
        if share_data_with_previous and i > 0:
            m._offset = first_off
            continue
        out += b"PK\x03\x04" + struct.pack(
            "<HHHHHIIIHH", 20, m.flags, method, 0, 0x21, crc, len(comp), usize, len(name), 0
        )
        out += name + comp
        if i == 0:
            first_off, first_len = m._offset, len(out) - m._offset
    del first_len
    cd_start = len(out)
    cd = bytearray()
    for m, comp in zip(members, comps, strict=True):
        name = _raw_name(m.name)
        crc = m.crc if m.crc is not None else zlib.crc32(m.data)
        usize = m.declared_size if m.declared_size is not None else len(m.data)
        attrs = (m.unix_mode << 16) if m.unix_mode is not None else 0
        csize32, usize32, off32 = len(comp), usize, m._offset
        extra = m.extra
        if m.zip64:
            extra = struct.pack("<HHQQQ", 1, 24, usize, len(comp), m._offset) + extra
            csize32 = usize32 = off32 = 0xFFFFFFFF
        cd += b"PK\x01\x02" + struct.pack(
            "<HHHHHHIIIHHHHHII",
            m.made_by, 20, m.flags, m.method, 0, 0x21, crc, csize32, usize32,
            len(name), len(extra), 0, 0, 0, attrs, off32,
        )  # fmt: skip
        cd += name + extra
    out += cd
    count = len(members) if count_override is None else count_override
    cd_size = len(cd)
    cd_off = cd_start + cd_offset_delta
    if zip64_eocd:
        rec_off = len(out)
        out += b"PK\x06\x06" + struct.pack(
            "<QHHIIQQQQ", 44, 45, 45, 0, 0, count, count, cd_size, cd_off
        )
        out += b"PK\x06\x07" + struct.pack("<IQI", 0, rec_off, 1)
        out += b"PK\x05\x06" + struct.pack(
            "<HHHHIIH", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, len(comment)
        )
    else:
        out += b"PK\x05\x06" + struct.pack(
            "<HHHHIIH", 0, 0, count & 0xFFFF, count & 0xFFFF, cd_size, cd_off, len(comment)
        )
    out += comment
    out += trailing
    return bytes(out)
