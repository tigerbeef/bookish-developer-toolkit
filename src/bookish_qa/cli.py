"""Command-line entry point.

Commands: ``scan <directory | zip>`` (read-only; optional ``--config`` and ``--manifest``) and
``manifest generate <directory | zip> --output FILE`` (the only command that writes, and only the
one new file it is told to create). Nothing is sent over the network.
"""

from __future__ import annotations

import argparse
import os
import sys
import traceback
from collections.abc import Sequence
from dataclasses import replace

from bookish_qa import __version__
from bookish_qa.config import ConfigError, ScanConfig, parse_size, validate
from bookish_qa.config_file import FAIL_ON_VALUES, LoadedConfig, load_config
from bookish_qa.errors import BookishError
from bookish_qa.manifest_gen import build_manifest
from bookish_qa.models import Severity
from bookish_qa.reporting import render_text
from bookish_qa.reporting.text import sanitize
from bookish_qa.safeout import write_new_file
from bookish_qa.scanner import scan_path

# Exit-code contract (documented in docs/architecture.md).
EXIT_OK = 0
EXIT_FINDINGS = 1  # findings at or above the --fail-on severity
EXIT_USAGE = 2  # bad arguments or invalid configuration
EXIT_INPUT = 3  # unreadable input, refused output, limit exceeded, or internal error


def _glob(text: str) -> str:
    if not text.strip("/"):
        raise argparse.ArgumentTypeError("pattern must not be empty")
    return text


def _size(text: str) -> int:
    """Bytes, with an optional K/M/G suffix (powers of 1024)."""
    try:
        return parse_size(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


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
        "--config",
        metavar="FILE",
        help="TOML configuration file (never discovered automatically). "
        "Command-line options override it.",
    )
    scan.add_argument(
        "--manifest",
        metavar="FILE",
        help="verify the product against this manifest (BQ200-BQ206); directories and ZIPs",
    )
    scan.add_argument(
        "--fail-on",
        choices=FAIL_ON_VALUES,
        default=None,
        help="exit with code 1 if any finding has at least this severity "
        "(default: error, or scan.fail_on from the configuration file)",
    )
    scan.add_argument(
        "--require-complete",
        action=argparse.BooleanOptionalAction,
        default=None,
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
    manifest = sub.add_parser(
        "manifest",
        help="create manifests",
        description="Manifest tools. 'generate' writes one new file and never overwrites.",
    )
    msub = manifest.add_subparsers(dest="manifest_command", metavar="ACTION")
    gen = msub.add_parser(
        "generate",
        help="write a deterministic manifest for a directory or ZIP",
        description=(
            "Hash every file of a directory or ZIP and write a manifest to --output. The output "
            "must not exist, must be outside the source, and its directory must already exist "
            "and not be reached through a link. Refuses if the source cannot be fully hashed."
        ),
    )
    gen.add_argument("source", help="directory or ZIP file to describe")
    gen.add_argument("--output", required=True, metavar="FILE", help="manifest file to create")
    gen.add_argument("--config", metavar="FILE", help="TOML configuration (limits only)")
    return parser


def _harden_streams() -> None:
    """Never crash on unencodable names; degrade to backslash escapes."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="backslashreplace")


def _error(message: str) -> None:
    sys.stderr.write(f"bookish-qa: error: {sanitize(message)}\n")


def _resolve(args: argparse.Namespace) -> tuple[ScanConfig, str, bool]:
    """Merge defaults, the configuration file and command-line options (the command line wins)."""
    loaded = load_config(args.config) if args.config else LoadedConfig(ScanConfig())
    cfg = loaded.scan
    if args.require:
        cfg = replace(cfg, required=tuple(args.require))
    if args.allow:
        cfg = replace(cfg, allowed=tuple(args.allow))
    if args.max_file_size is not None:
        cfg = replace(cfg, max_file_size=args.max_file_size)
    if args.manifest:
        cfg = replace(cfg, manifest_path=args.manifest)
    validate(cfg)
    fail_on = args.fail_on or loaded.fail_on or "error"
    if args.require_complete is not None:
        require_complete = bool(args.require_complete)
    else:
        require_complete = bool(loaded.require_complete)
    return cfg, fail_on, require_complete


def _run_scan(args: argparse.Namespace) -> int:
    cfg, fail_on_text, require_complete = _resolve(args)
    fail_on = None if fail_on_text == "never" else Severity.parse(fail_on_text)
    try:
        result = scan_path(args.path, cfg)
    except BookishError as exc:
        _error(str(exc))
        return EXIT_INPUT
    sys.stdout.write(render_text(result, fail_on, require_complete=require_complete))
    failed = result.should_fail(fail_on) or (require_complete and not result.complete)
    return EXIT_FINDINGS if failed else EXIT_OK


def _run_generate(args: argparse.Namespace) -> int:
    loaded = load_config(args.config) if args.config else LoadedConfig(ScanConfig())
    cfg = validate(loaded.scan)
    try:
        data, count = build_manifest(args.source, cfg)
        write_new_file(args.output, data, protected=[args.source])
    except BookishError as exc:
        _error(str(exc))
        return EXIT_INPUT
    name = os.path.basename(os.path.abspath(args.output))
    sys.stdout.write(f"Wrote manifest with {count} files to {sanitize(name)}\n")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    _harden_streams()
    if args.command is None:
        parser.print_help(sys.stdout)
        return EXIT_USAGE
    try:
        if args.command == "manifest":
            if args.manifest_command is None:
                _error("manifest: choose an action (generate)")
                return EXIT_USAGE
            return _run_generate(args)
        return _run_scan(args)
    except ConfigError as exc:
        _error(f"invalid configuration: {exc}")
        return EXIT_USAGE
    except Exception as exc:  # last-resort guard so the exit-code contract holds
        if os.environ.get("BOOKISH_QA_DEBUG"):
            traceback.print_exc()
        sys.stderr.write(f"bookish-qa: internal error ({type(exc).__name__}); please report it\n")
        return EXIT_INPUT
