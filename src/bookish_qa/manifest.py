"""Manifest schema (version 1): strict parsing, validation, loading and canonical serialisation.

A manifest lists the regular files a product is expected to contain::

    {
      "schema": "bookish-qa-manifest",
      "schema_version": 1,
      "hash_algorithm": "sha256",
      "files": [{"path": "docs/guide.pdf", "size": 1234, "sha256": "<64 lowercase hex>"}, ...]
    }

The manifest is untrusted input: it is size-limited, decoded as strict UTF-8, parsed with duplicate
keys, ``NaN``/``Infinity`` and over-deep nesting rejected, and checked against a closed schema
(unknown keys are errors). Schema errors make the whole manifest invalid (BQ201); a bad path on one
entry (unsafe, duplicate or naming the manifest itself) is reported as BQ206 and that declaration
is excluded from verification. Generated output is deterministic: entries sorted by path, sorted
keys, two-space indent, ASCII-only escapes, LF newlines and no timestamps.
"""

from __future__ import annotations

import json
import os
import re
import stat
from collections import Counter
from typing import Any, NoReturn

from bookish_qa.errors import LimitError
from bookish_qa.models import ManifestEntry, ManifestProblem, ManifestState
from bookish_qa.safefs import (
    ContainmentError,
    ContainmentUnavailableError,
    FileChangedError,
    read_contained,
)

SCHEMA_ID = "bookish-qa-manifest"
SCHEMA_VERSION = 1
HASH_ALGORITHM = "sha256"
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_MANIFEST_ENTRIES = 1_000_000
MAX_PATH_CHARS = 4096
MAX_COMPONENT_BYTES = 255
MAX_SIZE = 2**63 - 1
MAX_PROBLEMS = 50  # reported individually; the rest are summarised
MAX_NESTING = 8  # the schema needs 3 (object > array > object); anything deeper is refused

_TOP_KEYS = frozenset({"schema", "schema_version", "hash_algorithm", "files"})
_ENTRY_KEYS = frozenset({"path", "size", "sha256"})
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_DRIVE = re.compile(r"[A-Za-z]:")
_JSON_STRING = re.compile(r'"(?:[^"\\]|\\.)*"', re.DOTALL)
_NOT_BRACKET = re.compile(r"[^\[\]{}]")


class _InvalidError(Exception):
    """Internal: the manifest violates the schema (reported as BQ201)."""


def _fail(message: str) -> NoReturn:
    raise _InvalidError(message)


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            _fail(f"duplicate JSON key {key[:40]!a}")
        out[key] = value
    return out


def _no_constants(name: str) -> NoReturn:
    _fail(f"{name} is not allowed in JSON")


def path_problems(path: str) -> list[str]:
    """Reasons a manifest path is unsafe to treat as a scan-root-relative path (empty if safe)."""
    reasons: list[str] = []
    if not path:
        return ["empty path"]
    if len(path) > MAX_PATH_CHARS:
        reasons.append(f"longer than {MAX_PATH_CHARS} characters")
    if path.startswith("/"):
        reasons.append("absolute path")
    if "\\" in path:
        reasons.append("contains a backslash")
    if _DRIVE.match(path):
        reasons.append("starts with a drive letter")
    if any(ord(c) < 32 or ord(c) == 127 for c in path):
        reasons.append("contains control characters")
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        reasons.append("contains a lone surrogate")
    parts = path.split("/")
    if any(p in (".", "..") for p in parts):
        reasons.append("contains a '.' or '..' component")
    if "" in parts and not path.startswith("/"):
        reasons.append("contains an empty component (double or trailing slash)")
    if any(len(p.encode("utf-8", "surrogatepass")) > MAX_COMPONENT_BYTES for p in parts):
        reasons.append(f"a component is longer than {MAX_COMPONENT_BYTES} bytes")
    return reasons


def _check_nesting(text: str) -> None:
    """Refuse over-deep nesting *before* parsing, so safety never depends on the interpreter.

    Strings are removed first (brackets inside paths do not count); an unterminated string can only
    make the count larger, never hide a bracket. Runs in time linear in the manifest size.
    """
    depth = 0
    for char in _NOT_BRACKET.sub("", _JSON_STRING.sub('""', text)):
        if char in "[{":
            depth += 1
            if depth > MAX_NESTING:
                _fail(f"nested deeper than {MAX_NESTING} levels")
        else:
            depth -= 1


def _parse_json(data: bytes) -> Any:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        _fail("not valid UTF-8")
    _check_nesting(text)
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
    except _InvalidError:
        raise
    except RecursionError:
        _fail("nested too deeply")
    except ValueError as exc:  # JSONDecodeError and the int-digit limit
        _fail(f"not valid JSON ({type(exc).__name__})")


def parse_manifest(data: bytes, self_path: str | None = None) -> ManifestState:
    """Validate manifest bytes. Never raises for bad input; returns an ``invalid`` state instead."""
    try:
        return _parse(data, self_path)
    except _InvalidError as exc:
        problem = ManifestProblem("BQ201", f"Invalid manifest: {exc}.")
        return ManifestState("invalid", str(exc), problems=(problem,), self_path=self_path)


def _parse(data: bytes, self_path: str | None) -> ManifestState:
    doc = _parse_json(data)
    if not isinstance(doc, dict):
        _fail("top level must be an object")
    extra = sorted(set(doc) - _TOP_KEYS)
    if extra:
        _fail(f"unknown key {extra[0][:40]!a}")
    missing = sorted(_TOP_KEYS - set(doc))
    if missing:
        _fail(f"missing key {missing[0]!r}")
    if doc["schema"] != SCHEMA_ID:
        _fail(f"schema must be {SCHEMA_ID!r}")
    version = doc["schema_version"]
    if isinstance(version, bool) or not isinstance(version, int) or version != SCHEMA_VERSION:
        _fail(f"unsupported schema_version (this release supports {SCHEMA_VERSION})")
    if doc["hash_algorithm"] != HASH_ALGORITHM:
        _fail(f"hash_algorithm must be {HASH_ALGORITHM!r}")
    files = doc["files"]
    if not isinstance(files, list):
        _fail("files must be an array")
    if len(files) > MAX_MANIFEST_ENTRIES:
        _fail(f"more than {MAX_MANIFEST_ENTRIES} files")

    raw: list[ManifestEntry] = []
    for index, item in enumerate(files):
        where = f"files[{index}]"
        if not isinstance(item, dict):
            _fail(f"{where} must be an object")
        bad = sorted(set(item) - _ENTRY_KEYS)
        if bad:
            _fail(f"{where}: unknown key {bad[0][:40]!a}")
        gone = sorted(_ENTRY_KEYS - set(item))
        if gone:
            _fail(f"{where}: missing key {gone[0]!r}")
        path, size, digest = item["path"], item["size"], item["sha256"]
        if not isinstance(path, str):
            _fail(f"{where}: path must be a string")
        if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= MAX_SIZE:
            _fail(f"{where}: size must be an integer from 0 to {MAX_SIZE}")
        if not isinstance(digest, str) or not _HEX64.match(digest):
            _fail(f"{where}: sha256 must be 64 lowercase hexadecimal characters")
        raw.append(ManifestEntry(path, size, digest))

    problems: list[ManifestProblem] = []
    overflow = 0

    def report(code: str, message: str, path: str | None) -> None:
        nonlocal overflow
        if len(problems) < MAX_PROBLEMS:
            problems.append(ManifestProblem(code, message, path))
        else:
            overflow += 1

    counts = Counter(e.path for e in raw)
    kept: list[ManifestEntry] = []
    seen_dup: set[str] = set()
    for e in raw:
        reasons = path_problems(e.path)
        if self_path is not None and e.path == self_path:
            reasons.append("names the manifest itself")
        if reasons:
            report("BQ206", f"Unsafe manifest path: {'; '.join(reasons)}.", e.path)
        elif counts[e.path] > 1:
            if e.path not in seen_dup:
                seen_dup.add(e.path)
                report(
                    "BQ206", f"Duplicate manifest path: declared {counts[e.path]} times.", e.path
                )
        else:
            kept.append(e)
    if overflow:
        problems.append(
            ManifestProblem("BQ206", f"{overflow} further problematic manifest paths not listed.")
        )
    kept.sort(key=lambda e: e.path)
    return ManifestState(
        "loaded", entries=tuple(kept), problems=tuple(problems), self_path=self_path
    )


def _relative_inside(root: str, target: str) -> str | None:
    """``target`` relative to ``root`` as ``/`` path, or None if it is not inside ``root``."""
    try:
        rel = os.path.relpath(os.path.realpath(target), os.path.realpath(root))
    except ValueError:  # different drives on Windows
        return None
    if rel == os.curdir or rel == os.pardir or rel.startswith(os.pardir + os.sep):
        return None
    if os.path.isabs(rel):
        return None
    return "/".join(rel.split(os.sep))


def load_manifest(path: str, scan_root: str | None = None) -> ManifestState:
    """Read and validate a manifest file; never raises for bad or unreadable input.

    ``scan_root`` is the scanned directory (None for an archive); when the manifest lives inside it
    its relative path is recorded so it can be exempted from BQ203 and rejected as a declaration.
    """
    parent, name = os.path.split(os.path.abspath(path))
    try:
        st = os.lstat(os.path.join(parent, name))
    except FileNotFoundError:
        return ManifestState("missing", "the manifest file does not exist")
    except OSError:
        return ManifestState("missing", "the manifest file cannot be accessed")
    if not stat.S_ISREG(st.st_mode):
        return ManifestState(
            "missing", "the manifest path is not a regular file (links are refused)"
        )
    self_path = _relative_inside(scan_root, os.path.join(parent, name)) if scan_root else None
    try:
        data = read_contained(parent, name, MAX_MANIFEST_BYTES)
    except LimitError:
        problem = ManifestProblem("BQ201", "Invalid manifest: larger than the 16 MiB limit.")
        return ManifestState("invalid", "too large", problems=(problem,), self_path=self_path)
    except ContainmentUnavailableError:
        return ManifestState("missing", "cannot be read safely on this platform")
    except ContainmentError:
        return ManifestState("missing", "the manifest could not be opened safely (link or swap)")
    except FileChangedError:
        return ManifestState("missing", "the manifest changed while it was being read")
    except OSError:
        return ManifestState("missing", "the manifest could not be read")
    return parse_manifest(data, self_path)


def serialize_manifest(entries: list[ManifestEntry]) -> bytes:
    """Canonical manifest bytes for ``entries`` (deterministic; sorted by path)."""
    doc = {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "hash_algorithm": HASH_ALGORITHM,
        "files": [
            {"path": e.path, "size": e.size, "sha256": e.sha256}
            for e in sorted(entries, key=lambda e: e.path.encode("utf-8", "surrogatepass"))
        ],
    }
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")
