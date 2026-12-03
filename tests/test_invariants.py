"""Repository-level invariants enforced from day one.

* The package must not import networking modules (local-first guarantee).
* The repository must not contain credential-like files or strings.

These are tripwires, not a substitute for a dedicated secrets scanner.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

FORBIDDEN_MODULES = ("socket", "ssl", "http.client", "urllib.request", "ftplib", "smtplib")

SKIP_DIRS = {
    ".git", ".venv", "venv", "dist", "build", "node_modules",
    ".mypy_cache", ".ruff_cache", ".pytest_cache", "htmlcov", "__pycache__",
}  # fmt: skip
FORBIDDEN_NAMES = re.compile(
    r"^(\.env(\..*)?|id_rsa|id_ed25519|credentials\.json|.*\.(pem|key|p12|pfx))$"
)
# Patterns are assembled from fragments so this file never matches itself.
SECRET_PATTERNS = (
    re.compile("-----BEGIN " + r"(RSA |EC |OPENSSH |DSA )?" + "PRIVATE KEY-----"),
    re.compile("AK" + "IA" + r"[0-9A-Z]{16}"),
    re.compile("gh" + r"[pousr]_[A-Za-z0-9]{36,}"),
    re.compile("sk" + r"-[A-Za-z0-9]{32,}"),
)
MAX_SCAN_BYTES = 1_000_000


def _repo_files() -> list[Path]:
    files: list[Path] = []
    for path in REPO_ROOT.rglob("*"):
        if any(part in SKIP_DIRS for part in path.relative_to(REPO_ROOT).parts):
            continue
        if path.is_file():
            files.append(path)
    return files


def test_importing_cli_loads_no_network_modules() -> None:
    code = (
        "import sys, bookish_qa, bookish_qa.cli\n"
        f"bad = [m for m in {FORBIDDEN_MODULES!r} if m in sys.modules]\n"
        "sys.exit(','.join(bad) if bad else 0)\n"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", code],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == 0, f"network modules imported: {result.stderr.strip()}"


def test_no_credential_like_files_in_repo() -> None:
    offenders = [
        str(p.relative_to(REPO_ROOT)) for p in _repo_files() if FORBIDDEN_NAMES.match(p.name)
    ]
    assert offenders == []


def test_no_secret_like_strings_in_repo() -> None:
    offenders: list[str] = []
    for path in _repo_files():
        if path.stat().st_size > MAX_SCAN_BYTES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue  # binary or unreadable: out of scope for this tripwire
        if any(pattern.search(text) for pattern in SECRET_PATTERNS):
            offenders.append(str(path.relative_to(REPO_ROOT)))
    assert offenders == []


SRC_ROOT = REPO_ROOT / "src" / "bookish_qa"
# Calls that could mutate the filesystem or extract archives. The package must contain none.
FORBIDDEN_SOURCE_PATTERNS = (
    re.compile(r"\b(shutil|tempfile|subprocess)\b"),
    re.compile(r"\bos\.(remove|unlink|rmdir|rename|replace|mkdir|makedirs|chmod|utime|symlink|link|truncate)\b"),
    re.compile(r"\.(write_text|write_bytes|unlink|rmdir|mkdir|touch|rename|replace|symlink_to|chmod|extract|extractall)\("),
    re.compile(r"(?<![\w.])open\("),  # builtin open(); os.open is checked separately below
)  # fmt: skip


def test_package_source_contains_no_mutating_calls() -> None:
    offenders = []
    for path in SRC_ROOT.rglob("*.py"):
        if path.name == "safeout.py":  # the single sanctioned writer; see the tests below
            continue
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SOURCE_PATTERNS:
            if pattern.search(text):
                offenders.append(f"{path.relative_to(REPO_ROOT)}: {pattern.pattern}")
    assert offenders == []


def test_os_open_is_only_used_with_read_only_probe_flags() -> None:
    uses = sorted(
        str(p.relative_to(REPO_ROOT))
        for p in SRC_ROOT.rglob("*.py")
        if re.search(r"\bos\.open\(", p.read_text(encoding="utf-8"))
    )
    assert uses == [
        str(Path("src/bookish_qa/cli.py")),  # only the null device, asserted below
        str(Path("src/bookish_qa/safefs.py")),
        str(Path("src/bookish_qa/safeout.py")),
        str(Path("src/bookish_qa/sources/directory.py")),
        str(Path("src/bookish_qa/sources/zip_source.py")),
    ]


def test_cli_os_open_is_only_the_null_device() -> None:
    """The one ``os.open`` in cli.py silences stdout after a closed pipe (M6, D-1); nothing else."""
    text = (SRC_ROOT / "cli.py").read_text(encoding="utf-8")
    assert text.count("os.open(") == 1
    assert "os.open(os.devnull, os.O_WRONLY)" in text


def test_archive_sources_never_use_stdlib_archive_modules_or_extraction() -> None:
    """The ZIP source has its own bounded parser; stdlib archive modules are not imported."""
    pattern = re.compile(r"^\s*(import|from)\s+(zipfile|tarfile|shutil|gzip|bz2|lzma)", re.M)
    offenders = [
        str(p.relative_to(REPO_ROOT))
        for p in SRC_ROOT.rglob("*.py")
        if pattern.search(p.read_text(encoding="utf-8"))
    ]
    assert offenders == []


def test_zip_source_opens_read_only_and_never_executes_content() -> None:
    text = (SRC_ROOT / "sources" / "zip_source.py").read_text(encoding="utf-8")
    start = text.index("_OPEN_FLAGS = (")
    flags = text[start : text.index(")", start)]
    assert "O_RDONLY" in flags
    assert not re.search(r"O_(WRONLY|RDWR|CREAT|TRUNC|APPEND)", text)
    assert not re.search(r"(?<![\w.])(exec|eval|compile|__import__)\(", text)
    assert not re.search(r"importlib|os\.system|os\.exec|\.extract", text)


def test_content_reads_only_through_contained_or_archive_access() -> None:
    """Only safefs (contained reads), the ZIP source (the archive itself) and the directory probe
    (which never reads) may open files; safefs must not contain any uncontained fallback."""
    text = (SRC_ROOT / "safefs.py").read_text(encoding="utf-8")
    assert not re.search(r"(?<![\w.])open\(", text)
    assert "O_WRONLY" not in text and "O_RDWR" not in text and "O_CREAT" not in text


def test_only_safeout_creates_files_and_only_the_cli_uses_it() -> None:
    """The single writer is safeout.py, and only the CLI imports it (`manifest generate` and `scan --output`)."""
    importers = sorted(
        p.name
        for p in SRC_ROOT.rglob("*.py")
        if re.search(
            r"^\s*(from|import)\s+bookish_qa\.safeout", p.read_text(encoding="utf-8"), re.M
        )
    )
    assert importers == ["cli.py"]
    cli = (SRC_ROOT / "cli.py").read_text(encoding="utf-8")
    scan_body = cli[cli.index("def _run_scan") : cli.index("def _run_generate")]
    # `scan` writes only when the user passes --output, and only through the one guarded call.
    assert scan_body.count("write_new_file") == 1
    assert scan_body.index("if args.output:") < scan_body.index("write_new_file")
    gen_body = cli[cli.index("def _run_generate") : cli.index("def main")]
    assert gen_body.count("write_new_file") == 1
    assert cli.count("write_new_file(") == 2
