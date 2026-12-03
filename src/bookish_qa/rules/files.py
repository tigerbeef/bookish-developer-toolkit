"""Phase 1 file rules: BQ001-BQ010 (BQ003/005/006/007/008 added in M3).

Rules are pure functions over an :class:`Inventory`; they never touch the filesystem and never
read file contents.
"""

from __future__ import annotations

import fnmatch
import unicodedata
from collections import defaultdict
from collections.abc import Iterator

from bookish_qa.config import ScanConfig
from bookish_qa.globs import glob_match
from bookish_qa.models import EntryKind, Finding, Inventory, Severity

# Files that are legitimately empty by convention.
_INTENTIONALLY_EMPTY = frozenset({".gitkeep", ".keep", ".nojekyll", "__init__.py", "py.typed"})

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


# -- M3 rules -------------------------------------------------------------------------------------


def _files(inv: Inventory) -> Iterator[tuple[str, int | None]]:
    for e in inv.entries:
        if e.kind is EntryKind.FILE:
            yield e.path, e.size


def bq003_missing_required(inv: Inventory, cfg: ScanConfig) -> Iterator[Finding]:
    paths = [p for p, _ in _files(inv)]
    for pattern in cfg.required:
        if not any(glob_match(pattern, p) for p in paths):
            yield Finding(
                "BQ003", Severity.ERROR, f'Required file missing: nothing matches "{pattern}".',
                None, "Add the file or fix the --require pattern (matched against the whole path).",
            )  # fmt: skip


def bq005_duplicates(inv: Inventory) -> Iterator[Finding]:
    groups: dict[str, list[str]] = defaultdict(list)
    for e in inv.entries:
        if e.kind is EntryKind.FILE and e.sha256 and e.size:
            groups[e.sha256].append(e.path)
    for digest, paths in sorted(groups.items()):
        if len(paths) < 2:
            continue
        first, *rest = sorted(paths)
        for dup in rest:
            yield Finding(
                "BQ005", Severity.WARNING,
                f'Identical content to "{first}" (SHA-256 {digest[:12]}...).', dup,
                "Keep one copy unless the duplicate is intentional.",
            )  # fmt: skip


def bq006_unexpected(inv: Inventory, cfg: ScanConfig) -> Iterator[Finding]:
    if not cfg.allowed:
        return
    for path, _ in _files(inv):
        if not any(glob_match(p, path) for p in cfg.allowed):
            yield Finding(
                "BQ006", Severity.WARNING, "File is not covered by any allowed pattern.", path,
                "Remove it or extend the --allow patterns.",
            )  # fmt: skip


def bq007_size(inv: Inventory, cfg: ScanConfig) -> Iterator[Finding]:
    limit = cfg.max_file_size
    if limit is None:
        return
    for path, size in _files(inv):
        if size is not None and size > limit:
            yield Finding(
                "BQ007", Severity.WARNING, f"File is {size} bytes (limit {limit}).", path,
                "Compress, split or remove the file.",
            )  # fmt: skip


_WIN_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{d}" for d in "123456789\u00b9\u00b2\u00b3"}
    | {f"LPT{d}" for d in "123456789\u00b9\u00b2\u00b3"}
)
_WIN_INVALID = frozenset('<>:"|?*')
_MAX_COMPONENT_BYTES = 255
_MAX_PATH_CHARS = 260


def _name_problems(name: str, directory_source: bool) -> list[str]:
    problems: list[str] = []
    stem = name.split(".", 1)[0].rstrip(" ").upper()
    if stem in _WIN_RESERVED:
        problems.append("reserved Windows device name")
    bad = _WIN_INVALID | {"\\"} if directory_source else _WIN_INVALID
    if any(ch in bad or ord(ch) < 32 or ord(ch) == 127 for ch in name):
        problems.append('contains characters invalid on Windows (<>:"|?* or control characters)')
    if name not in (".", "..") and name.endswith((" ", ".")):
        problems.append("ends with a space or dot (Windows strips it)")
    cats = {unicodedata.category(ch) for ch in name}
    if "Cs" in cats:
        problems.append("contains undecodable bytes")
    if cats & {"Cf", "Zl", "Zp", "Co", "Cn"}:
        problems.append("contains invisible, bidirectional-control or unassigned characters")
    if len(name.encode("utf-8", "surrogatepass")) > _MAX_COMPONENT_BYTES:
        problems.append("name longer than 255 bytes")
    if "Cs" not in cats and unicodedata.normalize("NFC", name) != name:
        problems.append("not Unicode-NFC normalised (platforms may disagree on the name)")
    return problems


def bq008_portability(inv: Inventory) -> Iterator[Finding]:
    directory = inv.source_kind == "directory"
    seen: dict[str, str] = {}
    for e in inv.entries:
        name = e.path.rsplit("/", 1)[-1]
        problems = _name_problems(name, directory)
        if directory:  # archives already get duplicate/case checks from BQ105
            key = unicodedata.normalize("NFC", e.path).casefold()
            other = seen.setdefault(key, e.path)
            if other != e.path:
                problems.append(f'differs from "{other}" only by case or normalisation')
        long_path = len(e.path) > _MAX_PATH_CHARS
        if not problems and not long_path:
            continue
        if long_path:
            problems.append(f"path longer than {_MAX_PATH_CHARS} characters (Windows MAX_PATH)")
        only_long = long_path and len(problems) == 1
        yield Finding(
            "BQ008", Severity.INFO if only_long else Severity.WARNING,
            "Not portable: " + "; ".join(problems) + ".", e.path,
            "Rename it to a portable name before distributing.",
        )  # fmt: skip
