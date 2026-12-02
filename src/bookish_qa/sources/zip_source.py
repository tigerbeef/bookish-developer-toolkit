"""Read-only ZIP source with its own central-directory parser.

Safety properties (docs/threat-model.md section 1):

* Archive contents are **never extracted or written anywhere**, and never executed.
* The standard-library ``zipfile`` module is deliberately not used: it loads the whole central
  directory on open and trusts header sizes. Here the End-of-Central-Directory record is read
  first and entry count, central-directory size and comment length are checked *before*
  anything large is read.
* Limits are enforced on bytes actually produced while streaming (fixed 64 KiB chunks, never a
  whole entry in memory), not on declared header sizes.
* Only STORED and DEFLATE are decompressed. Other methods are reported, not decompressed.
* Overlapping entry ranges, local/central header disagreement and inconsistent offsets are
  reported as structural problems.
* A hostile archive is a *finding*, not a crash: every parse problem is recorded as an
  :class:`ArchiveIssue` or per-entry fact; only an unreadable or non-ZIP input raises.
"""

from __future__ import annotations

import hashlib
import itertools
import os
import re
import stat
import struct
import time
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import BinaryIO

from bookish_qa.config import ZipLimits
from bookish_qa.errors import InputError
from bookish_qa.models import ArchiveFacts, ArchiveIssue, Entry, EntryKind, Inventory
from bookish_qa.sources.directory import describe_error

_LOCAL = b"PK\x03\x04"
_EOCD = b"PK\x05\x06"
_CD = b"PK\x01\x02"
_EOCD64 = b"PK\x06\x06"
_LOC64 = b"PK\x06\x07"
_SPANNED = b"PK\x07\x08"
_CHUNK = 64 * 1024
_SUPPORTED_METHODS = {0, 8}
_AES_METHOD = 99
_MAGIC_START = (_LOCAL, _EOCD, _SPANNED)

# Read-only open; the path itself may be a link (followed once, like the directory root).
_OPEN_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_BINARY", 0)
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_CLOEXEC", 0)
)

_NESTED_EXTENSIONS = {
    ".zip": "ZIP", ".jar": "JAR", ".war": "WAR", ".apk": "APK", ".7z": "7z", ".rar": "RAR",
    ".tar": "tar", ".gz": "gzip", ".tgz": "tar.gz", ".bz2": "bzip2", ".xz": "xz", ".zst": "zstd",
}  # fmt: skip
_NESTED_MAGIC = (
    (b"PK\x03\x04", "ZIP"), (b"PK\x05\x06", "ZIP"), (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "RAR"), (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"), (b"\x28\xb5\x2f\xfd", "zstd"),
)  # fmt: skip
_DRIVE = re.compile(r"^[A-Za-z]:")


@dataclass(slots=True)
class _Raw:
    index: int
    name: str
    raw_name: bytes
    flags: int
    method: int
    crc: int
    csize: int
    usize: int
    offset: int
    attrs: int
    made_by: int
    need: int = 0
    data_start: int = -1  # -1: local header invalid
    data_end: int = -1


@dataclass(slots=True)
class _State:
    issues: list[ArchiveIssue] = field(default_factory=list)

    def add(self, code: str, message: str) -> None:
        self.issues.append(ArchiveIssue(code, message))


def _unsafe_reasons(name: str, *, undecodable: bool) -> tuple[str, ...]:
    reasons: list[str] = []
    if not name:
        reasons.append("empty name")
    if any(ord(c) < 32 or ord(c) == 127 for c in name):
        reasons.append("control or NUL character")
    if name.startswith(("/", "\\")):
        reasons.append("absolute path")
    if _DRIVE.match(name):
        reasons.append("drive letter")
    if ".." in re.split(r"[\\/]", name):
        reasons.append("parent-directory segment")
    if "\\" in name:
        reasons.append("backslash separator")
    if undecodable:
        reasons.append("invalid UTF-8 in name")
    return tuple(reasons)


def _decode_name(raw: bytes, flags: int) -> tuple[str, bool]:
    if flags & 0x800:
        try:
            return raw.decode("utf-8"), False
        except UnicodeDecodeError:
            return raw.decode("utf-8", errors="backslashreplace"), True
    return raw.decode("cp437"), False


def _classify_kind(raw: _Raw) -> tuple[EntryKind, str | None]:
    """Entry kind and special-entry label, from the name and the stored attributes."""
    name_is_dir = raw.name.endswith("/")
    if raw.made_by >> 8 in (3, 19):  # created on Unix: high 16 bits of the attributes are st_mode
        mode = raw.attrs >> 16
        fmt = stat.S_IFMT(mode)
        labels = {
            stat.S_IFLNK: "symbolic link", stat.S_IFCHR: "character device",
            stat.S_IFBLK: "block device", stat.S_IFIFO: "FIFO", stat.S_IFSOCK: "socket",
        }  # fmt: skip
        if fmt in labels:
            kind = EntryKind.SYMLINK if fmt == stat.S_IFLNK else EntryKind.OTHER
            return kind, labels[fmt]
        if fmt == stat.S_IFDIR:
            return EntryKind.DIRECTORY, None
    if name_is_dir or raw.attrs & 0x10:
        return EntryKind.DIRECTORY, None
    return EntryKind.FILE, None


def _parse_zip64_extra(extra: bytes, raw: dict[str, int]) -> bool:
    """Apply a ZIP64 extra field to ``raw`` (usize, csize, offset). False if malformed."""
    pos = 0
    while pos + 4 <= len(extra):
        tag, size = struct.unpack_from("<HH", extra, pos)
        body = extra[pos + 4 : pos + 4 + size]
        if len(body) != size:
            return False
        if tag == 1:
            cursor = 0
            for key in ("usize", "csize", "offset"):
                if raw[key] == 0xFFFFFFFF:
                    if cursor + 8 > len(body):
                        return False
                    raw[key] = struct.unpack_from("<Q", body, cursor)[0]
                    cursor += 8
        pos += 4 + size
    return pos == len(extra)


class ZipSource:
    """Enumerate and verify a ZIP archive into an :class:`Inventory` without extracting it."""

    kind = "zip"

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        limits: ZipLimits | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._path = os.fspath(path)
        self._limits = limits or ZipLimits()
        self._clock = clock or time.monotonic
        self.root_name = os.path.basename(os.path.realpath(self._path)) or "<archive>"

    def inventory(self) -> Inventory:
        try:
            fd = os.open(self._path, _OPEN_FLAGS)
        except FileNotFoundError as exc:
            raise InputError("cannot access scan path: does not exist") from exc
        except OSError as exc:
            raise InputError(f"cannot access scan path: {describe_error(exc)}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise InputError("scan path is neither a directory nor a regular file")
            size = st.st_size
        except BaseException:
            os.close(fd)
            raise
        with os.fdopen(fd, "rb") as fh:
            parser = _Parser(fh, size, self._limits, self._clock)
            entries, issues = parser.run()
        return Inventory(
            root_name=self.root_name,
            source_kind=self.kind,
            entries=entries,
            issues=issues,
        )


class _Parser:
    def __init__(
        self, fh: BinaryIO, size: int, limits: ZipLimits, clock: Callable[[], float]
    ) -> None:
        self.fh = fh
        self.size = size
        self.lim = limits
        self.state = _State()
        self.clock = clock
        self.deadline = None if limits.max_seconds is None else clock() + limits.max_seconds
        self.timed_out = False

    def _expired(self) -> bool:
        if self.timed_out:
            return True
        if self.deadline is not None and self.clock() > self.deadline:
            self.timed_out = True
            self.state.add(
                "limit",
                "Time budget exhausted; remaining content was not inspected.",
            )
        return self.timed_out

    # -- orchestration -----------------------------------------------------------------------

    def run(self) -> tuple[tuple[Entry, ...], tuple[ArchiveIssue, ...]]:
        cd = self._locate_central_directory()
        raws: list[_Raw] = []
        if cd is not None:
            cd_off, cd_size, count = cd
            raws = self._parse_central_directory(cd_off, cd_size, count)
            self._check_local_headers(raws, cd_off)
            self._check_overlaps(raws)
        entries = self._inspect(raws)
        ordered = tuple(sorted(entries, key=lambda e: e[0]))
        issues = tuple(sorted(self.state.issues, key=lambda i: (i.code, i.message)))
        return tuple(e for _, e in ordered), issues

    # -- end of central directory -------------------------------------------------------------

    def _read_at(self, offset: int, length: int) -> bytes:
        self.fh.seek(offset)
        return self.fh.read(length)

    def _locate_central_directory(self) -> tuple[int, int, int] | None:
        head = self._read_at(0, 4)
        looks_zip = head in _MAGIC_START
        tail_len = min(self.size, 22 + 65535)
        tail_off = self.size - tail_len
        tail = self._read_at(tail_off, tail_len)
        eocd_pos = -1
        pos = len(tail)
        while True:
            pos = tail.rfind(_EOCD, 0, pos)
            if pos < 0:
                break
            if pos + 22 <= len(tail):
                (comment_len,) = struct.unpack_from("<H", tail, pos + 20)
                if pos + 22 + comment_len == len(tail):
                    eocd_pos = pos
                    break
        if eocd_pos < 0:
            if not looks_zip:
                raise InputError("scan path is not a ZIP archive")
            self.state.add(
                "invalid",
                "End-of-central-directory record not found (archive truncated, damaged or "
                "has trailing data).",
            )
            return None
        eocd_abs = tail_off + eocd_pos
        (_, disk, cd_disk, n_disk, n_total, cd_size, cd_off, comment_len) = struct.unpack_from(
            "<IHHHHIIH", tail, eocd_pos
        )
        if comment_len > self.lim.max_comment_bytes:
            self.state.add(
                "limit",
                f"Archive comment is {comment_len} bytes (limit {self.lim.max_comment_bytes}).",
            )
            return None
        end_of_cd = eocd_abs
        if 0xFFFF in (n_total, n_disk) or 0xFFFFFFFF in (cd_size, cd_off):
            z64 = self._read_zip64(eocd_abs)
            if z64 is None:
                return None
            n_total, n_disk, cd_size, cd_off, end_of_cd, disk, cd_disk = z64
        if disk != 0 or cd_disk != 0 or n_disk != n_total:
            self.state.add("invalid", "Multi-disk (split) archives are not supported.")
            return None
        if n_total > self.lim.max_entries:
            self.state.add(
                "limit", f"Archive declares {n_total} entries (limit {self.lim.max_entries})."
            )
            return None
        if cd_size > self.lim.max_central_directory_bytes:
            self.state.add(
                "limit",
                f"Central directory is {cd_size} bytes "
                f"(limit {self.lim.max_central_directory_bytes}).",
            )
            return None
        if cd_off + cd_size != end_of_cd or cd_size < n_total * 46:
            self.state.add("invalid", "Central directory location or size is inconsistent.")
            return None
        return cd_off, cd_size, n_total

    def _read_zip64(self, eocd_abs: int) -> tuple[int, int, int, int, int, int, int] | None:
        if eocd_abs < 20:
            self.state.add("invalid", "ZIP64 locator is missing.")
            return None
        loc = self._read_at(eocd_abs - 20, 20)
        if len(loc) != 20 or loc[:4] != _LOC64:
            self.state.add("invalid", "ZIP64 locator is missing.")
            return None
        _, loc_disk, rec_off, total_disks = struct.unpack("<IIQI", loc)
        if loc_disk != 0 or total_disks != 1:
            self.state.add("invalid", "Multi-disk (split) archives are not supported.")
            return None
        if rec_off + 56 > eocd_abs - 20:
            self.state.add("invalid", "ZIP64 end-of-central-directory record is out of range.")
            return None
        rec = self._read_at(rec_off, 56)
        if len(rec) != 56 or rec[:4] != _EOCD64:
            self.state.add("invalid", "ZIP64 end-of-central-directory record is invalid.")
            return None
        _, _rec_size, _vm, _vn, disk, cd_disk, n_disk, n_total, cd_size, cd_off = struct.unpack(
            "<IQHHIIQQQQ", rec
        )
        return n_total, n_disk, cd_size, cd_off, rec_off, disk, cd_disk

    # -- central directory ---------------------------------------------------------------------

    def _parse_central_directory(self, cd_off: int, cd_size: int, count: int) -> list[_Raw]:
        cd = self._read_at(cd_off, cd_size)
        if len(cd) != cd_size:
            self.state.add("invalid", "Central directory is truncated.")
            return []
        raws: list[_Raw] = []
        pos = 0
        for index in range(count):
            if pos + 46 > len(cd) or cd[pos : pos + 4] != _CD:
                self.state.add("invalid", f"Central directory entry {index} is malformed.")
                return raws
            (
                _, made_by, need, flags, method, _mt, _md, crc, csize, usize,
                n_len, x_len, c_len, _disk, _iattr, attrs, offset,
            ) = struct.unpack_from("<IHHHHHHIIIHHHHHII", cd, pos)  # fmt: skip
            if n_len > self.lim.max_name_bytes or x_len > self.lim.max_extra_bytes:
                self.state.add(
                    "limit",
                    f"Entry {index} has an oversized name ({n_len} bytes) or extra field "
                    f"({x_len} bytes); remaining entries not read.",
                )
                return raws
            end = pos + 46 + n_len + x_len + c_len
            if end > len(cd):
                self.state.add("invalid", f"Central directory entry {index} is truncated.")
                return raws
            raw_name = cd[pos + 46 : pos + 46 + n_len]
            extra = cd[pos + 46 + n_len : pos + 46 + n_len + x_len]
            sizes = {"usize": usize, "csize": csize, "offset": offset}
            if not _parse_zip64_extra(extra, sizes):
                self.state.add("invalid", f"Entry {index} has a malformed extra field.")
                return raws
            name, _ = _decode_name(raw_name, flags)
            raws.append(
                _Raw(
                    index,
                    name,
                    raw_name,
                    flags,
                    method,
                    crc,
                    sizes["csize"],
                    sizes["usize"],
                    sizes["offset"],
                    attrs,
                    made_by,
                    need,
                )
            )
            pos = end
        if pos != len(cd):
            self.state.add("invalid", "Unexpected data after the last central-directory entry.")
        return raws

    def _check_local_headers(self, raws: list[_Raw], cd_off: int) -> None:
        for raw in raws:
            if self._expired():
                return
            if raw.offset + 30 > cd_off:
                self.state.add(
                    "invalid", f"Local header of '{raw.name}' lies outside the data area."
                )
                continue
            hdr = self._read_at(raw.offset, 30)
            if len(hdr) != 30 or hdr[:4] != _LOCAL:
                self.state.add("invalid", f"Local header of '{raw.name}' is missing or damaged.")
                continue
            (_, _v, _f, method, _t, _d, _c, _cs, _us, n_len, x_len) = struct.unpack(
                "<IHHHHHIIIHH", hdr
            )
            data_start = raw.offset + 30 + n_len + x_len
            data_end = data_start + raw.csize
            if data_end > cd_off:
                self.state.add("invalid", f"Data of '{raw.name}' extends past the data area.")
                continue
            if n_len > self.lim.max_name_bytes:
                self.state.add("invalid", f"Local header name of '{raw.name}' is oversized.")
                continue
            local_name = self._read_at(raw.offset + 30, n_len)
            if local_name != raw.raw_name:
                self.state.add("invalid", f"Local and central names differ for '{raw.name}'.")
                continue
            if method != raw.method:
                self.state.add(
                    "invalid", f"Local and central compression methods differ for '{raw.name}'."
                )
                continue
            raw.data_start, raw.data_end = data_start, data_end

    def _check_overlaps(self, raws: list[_Raw]) -> None:
        spans = sorted((r.offset, r.data_end, r.index, r.name) for r in raws if r.data_start >= 0)
        overlapping = 0
        first = ""
        for prev, cur in itertools.pairwise(spans):
            if cur[0] < prev[1]:
                overlapping += 1
                first = first or cur[3]
        if overlapping:
            self.state.add(
                "invalid",
                f"{overlapping} entries overlap another entry's data (first: '{first}'); "
                "possible overlapping-entry zip bomb.",
            )

    # -- per-entry inspection -----------------------------------------------------------------

    def _inspect(self, raws: list[_Raw]) -> list[tuple[tuple[str, int], Entry]]:
        total_out = 0
        total_comp = 0
        budget_hit = False
        out: list[tuple[tuple[str, int], Entry]] = []
        for raw in raws:
            kind, special = _classify_kind(raw)
            name, undecodable = _decode_name(raw.raw_name, raw.flags)
            pre_limit: str | None = None
            encrypted = bool(raw.flags & 0x2041) or raw.method == _AES_METHOD
            skipped: str | None = None
            if kind is EntryKind.DIRECTORY and (raw.csize or raw.usize):
                self.state.add(
                    "invalid",
                    f"Directory entry '{name}' carries data that is not inspected.",
                )
            if kind is not EntryKind.DIRECTORY and self._expired():
                skipped = "time budget exhausted"
            elif raw.data_start < 0:
                skipped = "damaged structure"
            elif special:
                skipped = "special entry"
            elif kind is EntryKind.DIRECTORY:
                skipped = "directory"
            elif encrypted:
                skipped = "encrypted"
            elif raw.method not in _SUPPORTED_METHODS:
                skipped = "unsupported compression method"
            elif raw.flags & 0x20 or raw.need > 63:
                skipped = "unsupported feature"
            elif raw.usize > self.lim.max_entry_bytes:
                skipped = "declared size over limit"
                pre_limit = "declared-size"
            elif budget_hit or total_out >= self.lim.max_total_bytes:
                skipped = "total size budget exhausted"
                if not budget_hit:
                    budget_hit = True
                    self.state.add(
                        "limit",
                        "Total decompressed size limit reached; remaining entries were not "
                        "inspected.",
                    )
            nested = self._nested_by_name(name) if kind is EntryKind.FILE else None
            dir_crc_bad = (
                kind is EntryKind.DIRECTORY and not (raw.csize or raw.usize) and raw.crc != 0
            )
            result = _Stream()
            if skipped is None:
                result = self._stream(raw, self.lim.max_total_bytes - total_out)
                total_out += result.actual
                total_comp += raw.csize
                if result.limit == "total-bytes" and not budget_hit:
                    budget_hit = True
                    self.state.add(
                        "limit",
                        "Total decompressed size limit reached; remaining entries were not "
                        "inspected.",
                    )
                nested = nested or result.nested
                if result.limit == "time":
                    self._expired()
            facts = ArchiveFacts(
                method=raw.method,
                compressed_size=raw.csize,
                declared_size=raw.usize,
                actual_size=result.actual if skipped is None else None,
                encrypted=encrypted,
                crc_ok=False if dir_crc_bad else result.crc_ok,
                unsafe=_unsafe_reasons(name, undecodable=undecodable),
                special=special,
                nested=nested,
                ratio_exceeded=result.ratio_exceeded,
                size_mismatch=result.size_mismatch,
                corrupt=result.corrupt,
                limit=result.limit or pre_limit,
                skipped=skipped,
            )
            path = name[:-1] if kind is EntryKind.DIRECTORY and name.endswith("/") else name
            out.append(
                (
                    (path, raw.index),
                    Entry(path, kind, size=raw.usize, archive=facts, sha256=result.sha256),
                )
            )
        if (
            total_comp
            and total_out > self.lim.ratio_min_bytes
            and total_out > self.lim.max_ratio * total_comp
        ):
            self.state.add(
                "ratio",
                f"Aggregate compression ratio is at least {total_out // total_comp}:1 "
                f"(limit {self.lim.max_ratio}:1).",
            )
        return out

    @staticmethod
    def _nested_by_name(name: str) -> str | None:
        lower = name.lower()
        for ext, label in _NESTED_EXTENSIONS.items():
            if lower.endswith(ext):
                return label
        return None

    def _stream(self, raw: _Raw, remaining_total: int) -> _Stream:
        lim = self.lim
        res = _Stream()
        cap = min(lim.max_entry_bytes, remaining_total)
        crc = 0
        digest = hashlib.sha256()
        left = raw.csize
        self.fh.seek(raw.data_start)
        decomp = zlib.decompressobj(-15) if raw.method == 8 else None
        head = b""
        complete = False
        ratio_cap = lim.max_ratio * max(raw.csize, 1)
        while True:
            if decomp is not None and decomp.unconsumed_tail:
                buf = decomp.unconsumed_tail
            else:
                if left == 0 and decomp is None:
                    complete = True
                    break
                if left == 0:
                    break
                buf = self.fh.read(min(_CHUNK, left))
                if not buf:
                    res.corrupt = True
                    break
                left -= len(buf)
            if decomp is None:
                piece = buf
            else:
                try:
                    piece = decomp.decompress(buf, _CHUNK)
                except zlib.error:
                    res.corrupt = True
                    break
            if self._expired():
                res.limit = "time"
                break
            if piece:
                res.actual += len(piece)
                crc = zlib.crc32(piece, crc)
                digest.update(piece)
                if len(head) < 8:
                    head = (head + piece)[:8]
                if res.actual > cap:
                    res.limit = (
                        "total-bytes" if remaining_total < lim.max_entry_bytes else "entry-bytes"
                    )
                    break
                if res.actual > raw.usize:
                    res.size_mismatch = True
                    break
                if res.actual > lim.ratio_min_bytes and res.actual > ratio_cap:
                    res.ratio_exceeded = True
                    break
            if decomp is not None:
                if decomp.eof:
                    complete = left == 0 and not decomp.unused_data
                    if not complete:
                        res.size_mismatch = True
                    break
                if not piece and decomp.unconsumed_tail == buf:
                    res.corrupt = True  # no progress: refuse rather than loop
                    break
        if (
            decomp is not None
            and not decomp.eof
            and not (res.corrupt or res.limit or res.size_mismatch or res.ratio_exceeded)
        ):
            res.corrupt = True  # compressed data ended before the deflate stream did
        aborted = bool(res.limit or res.ratio_exceeded or res.size_mismatch or res.corrupt)
        if complete and not aborted:
            res.crc_ok = crc == raw.crc
            if res.actual != raw.usize:
                res.size_mismatch = True
            if res.crc_ok and not res.size_mismatch and raw.method in (0, 8):
                res.sha256 = digest.hexdigest()
        if raw.method == 0 and raw.csize != raw.usize:
            res.size_mismatch = True
        if head:
            for magic, label in _NESTED_MAGIC:
                if head.startswith(magic):
                    res.nested = label
                    break
        return res


@dataclass(slots=True)
class _Stream:
    actual: int = 0
    crc_ok: bool | None = None
    ratio_exceeded: bool = False
    size_mismatch: bool = False
    corrupt: bool = False
    limit: str | None = None
    nested: str | None = None
    sha256: str | None = None
