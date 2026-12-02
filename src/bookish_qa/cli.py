"""Command-line entry point.

Implemented: ``scan <directory | zip>`` (read-only). Planned: config, JSON/Markdown
reports, manifests (later milestones). The CLI writes only to stdout/stderr.
"""

from __future__ import annotations

import argparse
import os
import sys
import traceback
from collections.abc import Sequence

from bookish_qa import __version__
from bookish_qa.config import ScanConfig
from bookish_qa.errors import InputError
from bookish_qa.models import Severity
from bookish_qa.reporting import render_text
from bookish_qa.scanner import scan_path

# Exit-code contract (documented in docs/architecture.md).
EXIT_OK = 0
EXIT_FINDINGS = 1  # findings at or above the --fail-on severity
EXIT_USAGE = 2  # bad arguments or invalid configuration
EXIT_INPUT = 3  # unreadable input, limit exceeded, or internal error

_FAIL_ON_CHOICES = ("error", "warning", "info", "never")
_UNITS = {"k": 1024, "m": 1024**2, "g": 1024**3}


def _glob(text: str) -> str:
    if not text.strip("/"):
        raise argparse.ArgumentTypeError("pattern must not be empty")
    return text


def _size(text: str) -> int:
    """Bytes, with an optional K/M/G suffix (powers of 1024)."""
    raw = text.strip().lower()
    mult = _UNITS.get(raw[-1:], 1)
    digits = raw[:-1] if raw[-1:] in _UNITS else raw
    if not digits.isascii() or not digits.isdigit() or int(digits) < 1:
        raise argparse.ArgumentTypeError(f"invalid size: {text!r} (use e.g. 500000, 20M, 2G)")
    return int(digits) * mult


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser."""
    parser = argparse.ArgumentParser(
        prog="bookish-qa",
        description=(
            "Local-first quality assurance for digital products, templates, ebooks, "
            "software packages and downloadable bundles."
        ),
        epilog=(
            "Scans are read-only and never extract archives. Nothing is sent over the network."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    scan = sub.add_parser(
        "scan",
        help="scan a directory or a ZIP archive (read-only)",
        description=(
            "Scan a directory tree or a ZIP archive without modifying it. Links are never "
            "followed and archives are never extracted."
        ),
    )
    scan.add_argument("path", help="directory or ZIP file to scan")
    scan.add_argument(
        "--fail-on",
        choices=_FAIL_ON_CHOICES,
        default="error",
        help="exit with code 1 if any finding has at least this severity (default: error)",
    )
    scan.add_argument(
        "--require-complete",
        action="store_true",
        help="also exit 1 if the inspection was incomplete (encrypted, unsupported or "
        "over-limit content, unreadable entries, ...)",
    )
    scan.add_argument(
        "--require",
        action="append",
        default=[],
        type=_glob,
        metavar="GLOB",
        help="BQ003: a file matching this glob must exist (repeatable). Matched against the whole "
        "relative path; '*' does not cross '/', '**' does. Example: --require README.md",
    )
    scan.add_argument(
        "--allow",
        action="append",
        default=[],
        type=_glob,
        metavar="GLOB",
        help="BQ006: if given, every file must match one of these globs (repeatable)",
    )
    scan.add_argument(
        "--max-file-size",
        type=_size,
        metavar="SIZE",
        help="BQ007: flag files larger than SIZE bytes (suffix K, M or G allowed)",
    )
    return parser


def _harden_streams() -> None:
    """Never crash on unencodable names; degrade to backslash escapes."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="backslashreplace")


def _run_scan(
    path: str,
    fail_on_text: str,
    *,
    require_complete: bool = False,
    config: ScanConfig | None = None,
) -> int:
    fail_on = None if fail_on_text == "never" else Severity.parse(fail_on_text)
    try:
        result = scan_path(path, config)
    except InputError as exc:
        sys.stderr.write(f"bookish-qa: error: {exc}\n")
        return EXIT_INPUT
    sys.stdout.write(render_text(result, fail_on, require_complete=require_complete))
    failed = result.should_fail(fail_on) or (require_complete and not result.complete)
    return EXIT_FINDINGS if failed else EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    _harden_streams()
    if args.command is None:
        parser.print_help(sys.stdout)
        return EXIT_USAGE
    try:
        config = ScanConfig(
            required=tuple(args.require),
            allowed=tuple(args.allow),
            max_file_size=args.max_file_size,
        )
        return _run_scan(
            args.path, args.fail_on, require_complete=args.require_complete, config=config
        )
    except Exception as exc:  # last-resort guard so the exit-code contract holds
        if os.environ.get("BOOKISH_QA_DEBUG"):
            traceback.print_exc()
        sys.stderr.write(f"bookish-qa: internal error ({type(exc).__name__}); please report it\n")
        return EXIT_INPUT
