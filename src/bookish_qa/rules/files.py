"""Phase 1 file rules implemented in M1: BQ001, BQ002, BQ004, BQ009, BQ010.

Rules are pure functions over an :class:`Inventory`; they never touch the filesystem and never
read file contents.
"""

from __future__ import annotations

import fnmatch
from collections.abc import Iterator

from bookish_qa.models import EntryKind, Finding, Inventory, Severity

# Files that are legitimately empty by convention.
_INTENTIONALLY_EMPTY = frozenset({".gitkeep", ".keep", ".nojekyll", "__init__.py"})

_SENSITIVE_PATTERNS = (
    ".env", ".env.*", "*.pem", "*.p12", "*.pfx", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    "credentials.json", ".npmrc", ".pypirc", ".netrc",
)  # fmt: skip
_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist")
_JUNK_PATTERNS = (
    ".DS_Store", "Thumbs.db", "desktop.ini", "__MACOSX", ".git", ".svn", ".hg", "__pycache__",
    "*.pyc", "*.pyo", "*.swp", "*.swo", "*~", ".idea", ".vscode",
)  # fmt: skip


def _first_match(name: str, patterns: tuple[str, ...]) -> str | None:
    folded = name.casefold()
    for pattern in patterns:
        if fnmatch.fnmatchcase(folded, pattern.casefold()):
            return pattern
    return None


def bq001_empty_file(inv: Inventory) -> Iterator[Finding]:
    for e in inv.entries:
        if e.kind is not EntryKind.FILE or e.error or e.size != 0:
            continue
        if e.path.rsplit("/", 1)[-1] in _INTENTIONALLY_EMPTY:
            continue
        yield Finding(
            "BQ001", Severity.WARNING, "Empty file (0 bytes).", e.path,
            "Add the intended content or remove the file from the release.",
        )  # fmt: skip


def bq002_empty_directory(inv: Inventory) -> Iterator[Finding]:
    parents = {e.path.rpartition("/")[0] for e in inv.entries if "/" in e.path}
    for e in inv.entries:
        if e.kind is EntryKind.DIRECTORY and not e.error and e.path not in parents:
            yield Finding(
                "BQ002", Severity.INFO, "Empty directory.", e.path,
                "Remove it, or add content if it is meant to ship.",
            )  # fmt: skip


def bq004_forbidden_files(inv: Inventory) -> Iterator[Finding]:
    flagged_dirs: list[str] = []
    for e in inv.entries:  # entries are sorted, so parents precede children
        if any(e.path.startswith(prefix) for prefix in flagged_dirs):
            continue  # report the outermost forbidden item only
        name = e.path.rsplit("/", 1)[-1]
        sensitive = _first_match(name, _SENSITIVE_PATTERNS)
        if sensitive and name.casefold().endswith(_TEMPLATE_SUFFIXES):
            sensitive = None  # e.g. ".env.example" is a template, not a secret
        junk = None if sensitive else _first_match(name, _JUNK_PATTERNS)
        if not (sensitive or junk):
            continue
        if e.kind is EntryKind.DIRECTORY:
            flagged_dirs.append(e.path + "/")
        if sensitive:
            yield Finding(
                "BQ004", Severity.ERROR,
                f'Possibly sensitive file (matched "{sensitive}"). Contents were not read.',
                e.path, "Remove it from the release; it may contain credentials or keys.",
            )  # fmt: skip
        else:
            yield Finding(
                "BQ004", Severity.WARNING,
                f'Forbidden junk (matched "{junk}").', e.path,
                "Remove operating-system, editor and version-control artefacts before release.",
            )  # fmt: skip


def bq009_links_and_special(inv: Inventory) -> Iterator[Finding]:
    for e in inv.entries:
        if e.kind is EntryKind.SYMLINK:
            yield Finding(
                "BQ009", Severity.WARNING,
                "Symbolic link or reparse point; not followed.", e.path,
                "Links may break or escape the bundle when distributed. Ship real files.",
            )  # fmt: skip
        elif e.kind is EntryKind.OTHER and not e.error:
            yield Finding(
                "BQ009", Severity.WARNING,
                "Special file (device, socket or FIFO); not inspected.", e.path,
                "Special files cannot be distributed. Remove it.",
            )  # fmt: skip


def bq010_unreadable(inv: Inventory) -> Iterator[Finding]:
    for e in inv.entries:
        if e.error:
            yield Finding(
                "BQ010", Severity.ERROR, f"Could not be inspected: {e.error}.", e.path,
                "Fix permissions or re-run once the tree is stable; the result is incomplete.",
            )  # fmt: skip
