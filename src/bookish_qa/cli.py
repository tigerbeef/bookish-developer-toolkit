"""Command-line entry point.

M0 ships only the skeleton: ``--version`` and ``--help``. No filesystem access happens
here. Scanning arrives in later milestones and will remain read-only by default.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from bookish_qa import __version__

# Exit-code contract (documented in docs/architecture.md; stable from v0.1.0).
EXIT_OK = 0
EXIT_FINDINGS = 1  # findings at or above the --fail-on severity
EXIT_USAGE = 2  # bad arguments or invalid configuration
EXIT_INPUT = 3  # unreadable input or internal error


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
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    parser.parse_args(argv)
    # No subcommands exist yet (arrive from M1). Show help and signal a usage error.
    parser.print_help(sys.stdout)
    return EXIT_USAGE
