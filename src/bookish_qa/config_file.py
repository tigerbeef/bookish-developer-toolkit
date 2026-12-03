"""Strict TOML configuration loader.

The file is untrusted input. It is read through :func:`safefs.read_contained` (no links, regular
file only, at most :data:`config.MAX_CONFIG_BYTES`), decoded as strict UTF-8, parsed with
``tomllib`` and checked against a closed schema: unknown tables or keys, wrong types and
out-of-range values are all rejected with a :class:`ConfigError` naming the offending key.
Configuration is never discovered automatically (a file inside a scanned tree cannot change how
that tree is judged); it is used only when ``--config`` names it.

Schema (``schema_version = 1`` is required)::

    schema_version = 1
    [scan]      max_entries, max_depth, fail_on, require_complete
    [files]     required = [...], allowed = [...], max_file_size
    [hashing]   max_file_bytes, max_total_bytes
    [archive]   max_entries, max_central_directory_bytes, max_comment_bytes, max_name_bytes,
                max_extra_bytes, max_entry_bytes, max_total_bytes, max_ratio, ratio_min_bytes,
                max_seconds
    [rules.severity]   BQ###  = "error" | "warning" | "info" | "off"
    [manifest]  path
"""

from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, fields, replace
from typing import Any

from bookish_qa.config import (
    MAX_CONFIG_BYTES,
    SEVERITY_NAMES,
    ConfigError,
    ScanConfig,
    ZipLimits,
    parse_size,
    validate,
)
from bookish_qa.errors import LimitError
from bookish_qa.rules import RULES
from bookish_qa.safefs import (
    ContainmentError,
    ContainmentUnavailableError,
    FileChangedError,
    read_contained,
)

SCHEMA_VERSION = 1
FAIL_ON_VALUES = ("error", "warning", "info", "never")

_TOP = {"schema_version", "scan", "files", "hashing", "archive", "rules", "manifest"}
_SCAN = {"max_entries", "max_depth", "fail_on", "require_complete"}
_FILES = {"required", "allowed", "max_file_size"}
_HASHING = {"max_file_bytes", "max_total_bytes"}
_ARCHIVE = {f.name for f in fields(ZipLimits)}
_RULES = {"severity"}
_MANIFEST = {"path"}


@dataclass(frozen=True, slots=True)
class LoadedConfig:
    scan: ScanConfig
    fail_on: str | None = None  # None: not set in the file
    require_complete: bool | None = None


def _shown(text: object) -> str:
    s = str(text)
    return ascii(s[:60]) + ("..." if len(s) > 60 else "")


def _table(data: Mapping[str, Any], key: str, allowed: set[str], where: str) -> Mapping[str, Any]:
    value = data.get(key, {})
    if not isinstance(value, dict):
        raise ConfigError(f"{where}: must be a table")
    for k in value:
        if k not in allowed:
            raise ConfigError(f"{where}.{_shown(k)}: unknown key")
    return value


def _int(where: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{where}: must be an integer")
    return value


def _size(where: str, value: object) -> int:
    """An integer byte count or a string such as ``"20M"``."""
    if isinstance(value, str):
        try:
            return parse_size(value)
        except ValueError as exc:
            raise ConfigError(f"{where}: {exc}") from None
    return _int(where, value)


def _str_list(where: str, value: object) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where}: must be an array of strings")
    return tuple(value)


def parse_config(text: str, *, base_dir: str | None = None) -> LoadedConfig:
    """Parse and validate configuration text. ``base_dir`` resolves ``manifest.path``."""
    if len(text.encode("utf-8", "surrogatepass")) > MAX_CONFIG_BYTES:
        raise ConfigError(f"configuration is larger than {MAX_CONFIG_BYTES} bytes")
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError, ValueError, OverflowError) as exc:
        detail = str(exc) if isinstance(exc, tomllib.TOMLDecodeError) else type(exc).__name__
        raise ConfigError(f"invalid TOML: {detail[:200]}") from None
    for key in data:
        if key not in _TOP:
            raise ConfigError(f"{_shown(key)}: unknown top-level key")
    if "schema_version" not in data:
        raise ConfigError("schema_version is required (this release supports 1)")
    if _int("schema_version", data["schema_version"]) != SCHEMA_VERSION:
        raise ConfigError(f"schema_version: unsupported (this release supports {SCHEMA_VERSION})")

    cfg = ScanConfig()
    scan = _table(data, "scan", _SCAN, "scan")
    if "max_entries" in scan:
        cfg = replace(cfg, max_entries=_int("scan.max_entries", scan["max_entries"]))
    if "max_depth" in scan:
        cfg = replace(cfg, max_depth=_int("scan.max_depth", scan["max_depth"]))
    fail_on: str | None = None
    if "fail_on" in scan:
        fail_on = scan["fail_on"]
        if fail_on not in FAIL_ON_VALUES:
            raise ConfigError(f"scan.fail_on: must be one of {FAIL_ON_VALUES}")
    require_complete: bool | None = None
    if "require_complete" in scan:
        require_complete = scan["require_complete"]
        if not isinstance(require_complete, bool):
            raise ConfigError("scan.require_complete: must be true or false")

    files = _table(data, "files", _FILES, "files")
    if "required" in files:
        cfg = replace(cfg, required=_str_list("files.required", files["required"]))
    if "allowed" in files:
        cfg = replace(cfg, allowed=_str_list("files.allowed", files["allowed"]))
    if "max_file_size" in files:
        cfg = replace(cfg, max_file_size=_size("files.max_file_size", files["max_file_size"]))

    hashing = _table(data, "hashing", _HASHING, "hashing")
    if "max_file_bytes" in hashing:
        cfg = replace(
            cfg, hash_max_bytes=_size("hashing.max_file_bytes", hashing["max_file_bytes"])
        )
    if "max_total_bytes" in hashing:
        cfg = replace(
            cfg, hash_total_bytes=_size("hashing.max_total_bytes", hashing["max_total_bytes"])
        )

    archive = _table(data, "archive", _ARCHIVE, "archive")
    limits = ZipLimits()
    for name, value in archive.items():
        if name == "max_seconds":
            if isinstance(value, bool) or not isinstance(value, int | float):
                raise ConfigError("archive.max_seconds: must be a number")
            limits = replace(limits, max_seconds=float(value))
        else:
            limits = replace(limits, **{name: _size(f"archive.{name}", value)})
    cfg = replace(cfg, zip_limits=limits)

    rules = _table(data, "rules", _RULES, "rules")
    severity = rules.get("severity", {})
    if not isinstance(severity, dict):
        raise ConfigError("rules.severity: must be a table")
    known = {r.rule_id for r in RULES}
    pairs: list[tuple[str, str]] = []
    for rule_id, level in severity.items():
        if rule_id not in known:
            raise ConfigError(f"rules.severity.{_shown(rule_id)}: unknown rule")
        if not isinstance(level, str) or level not in SEVERITY_NAMES:
            raise ConfigError(f"rules.severity.{rule_id}: must be one of {SEVERITY_NAMES}")
        pairs.append((rule_id, level))
    cfg = replace(cfg, severities=tuple(sorted(pairs)))

    manifest = _table(data, "manifest", _MANIFEST, "manifest")
    if "path" in manifest:
        mpath = manifest["path"]
        if not isinstance(mpath, str) or not mpath or "\x00" in mpath or len(mpath) > 1024:
            raise ConfigError("manifest.path: must be a non-empty path string")
        cfg = replace(
            cfg,
            manifest_path=os.path.normpath(
                mpath if os.path.isabs(mpath) or base_dir is None else os.path.join(base_dir, mpath)
            ),
        )
    return LoadedConfig(validate(cfg), fail_on, require_complete)


def load_config(path: str) -> LoadedConfig:
    """Read, parse and validate a TOML configuration file. Raises :class:`ConfigError`."""
    parent, name = os.path.split(os.path.abspath(path))
    try:
        raw = read_contained(parent, name, MAX_CONFIG_BYTES)
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigError("configuration is not valid UTF-8") from None
    except LimitError:
        raise ConfigError(f"configuration is larger than {MAX_CONFIG_BYTES} bytes") from None
    except ContainmentUnavailableError:
        raise ConfigError("cannot read configuration safely on this platform") from None
    except ContainmentError:
        raise ConfigError(
            "cannot read configuration: it must be an existing regular file (not a link)"
        ) from None
    except FileChangedError:
        raise ConfigError("configuration changed while it was being read") from None
    except OSError:
        raise ConfigError("cannot read configuration") from None
    return parse_config(text, base_dir=parent)
