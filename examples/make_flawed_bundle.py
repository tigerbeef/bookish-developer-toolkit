"""Create a small, deliberately flawed bundle (and optionally a flawed ZIP) to try Bookish QA on.

    python examples/make_flawed_bundle.py DEST_DIR [--zip DEST.zip]

DEST_DIR (and DEST.zip) must not exist. Everything written is synthetic. The ``.env`` file contains
a harmless placeholder, not a credential; it exists so that rule BQ004 has something to report.
The optional ZIP is only ever *inspected* by Bookish QA, never extracted: it contains an entry whose
name tries to climb out of its folder (BQ100) and two entries with the same name (BQ105).

This is an example helper, not part of the installed package.
"""

from __future__ import annotations

import argparse
import sys
import zipfile
from pathlib import Path

FILES = {
    "README.md": "# Flawed example\n\nA made-up product with deliberate problems.\n",
    "docs/guide.md": "# Guide\n\nSame text in two places.\n",
    "docs/guide-copy.md": "# Guide\n\nSame text in two places.\n",  # BQ005 duplicate content
    "docs/empty-notes.txt": "",  # BQ001 empty file
    ".env": "EXAMPLE_ONLY=placeholder\n",  # BQ004 sensitive file name (contents are never read)
    "Thumbs.db": "not a real thumbnail database\n",  # BQ004 junk file
    "CON.txt": None,  # BQ008 is shown by the ZIP (Windows cannot create this name)
}


def make_directory(dest: Path) -> None:
    dest.mkdir(parents=True)
    for name, text in FILES.items():
        if text is None:
            continue
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    (dest / "docs" / "old-drafts").mkdir()  # BQ002 empty directory


def make_zip(dest: Path) -> None:
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("README.md", FILES["README.md"] or "")
        zf.writestr("CON.txt", "reserved name on Windows\n")  # BQ008
        zf.writestr("../outside.txt", "tries to leave its folder\n")  # BQ100
        zf.writestr("docs/guide.md", "first\n")
        zf.writestr("docs/guide.md", "second\n")  # BQ105 duplicate name (Python warns; expected)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("dest", type=Path, help="directory to create (must not exist)")
    parser.add_argument("--zip", type=Path, metavar="FILE", help="also create a flawed ZIP")
    args = parser.parse_args(argv)
    for path in (args.dest, args.zip):
        if path is not None and path.exists():
            sys.stderr.write(f"refused: {path.name} already exists (nothing is overwritten)\n")
            return 3
    make_directory(args.dest)
    sys.stdout.write(f"created {args.dest.name}\n")
    if args.zip is not None:
        import warnings

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)  # zipfile warns about the duplicate name
            make_zip(args.zip)
        sys.stdout.write(f"created {args.zip.name}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
