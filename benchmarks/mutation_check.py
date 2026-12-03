"""Targeted mutation checks for archive-safety controls (manual; restores files afterwards).

    python benchmarks/mutation_check.py

Each mutant disables or weakens one safety control; the relevant tests must FAIL ("killed").
A surviving mutant means a control is not protected by a test.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ZIP = "src/bookish_qa/sources/zip_source.py"
SAFEFS = "src/bookish_qa/safefs.py"
SAFEOUT = "src/bookish_qa/safeout.py"
DIRSRC = "src/bookish_qa/sources/directory.py"
TEXT = "src/bookish_qa/reporting/text.py"
MARKDOWN = "src/bookish_qa/reporting/markdown.py"
MANIFEST = "src/bookish_qa/manifest.py"
HASHING = "src/bookish_qa/hashing.py"
CONFIG = "src/bookish_qa/config.py"
CLI = "src/bookish_qa/cli.py"
FILES = "src/bookish_qa/rules/files.py"
RULES_MANIFEST = "src/bookish_qa/rules/manifest.py"
REPORT_DATA = "src/bookish_qa/reporting/data.py"
OUT_TESTS = ["tests/test_safeout.py", "tests/test_report_cli.py", "tests/test_manifest_generate.py"]
DIR_TESTS = ["tests/test_directory_source.py", "tests/test_scan_integration.py"]
REPORT_TESTS = ["tests/test_reports.py", "tests/test_report_cli.py", "tests/test_text_report.py"]
ZIP_TESTS = [
    "tests/test_zip_source.py",
    "tests/test_zip_corruption.py",
    "tests/test_completeness.py",
]

MUTANTS: list[tuple[str, str, str, str, list[str]]] = [
    (
        "ratio check removed",
        ZIP,
        "if res.actual > lim.ratio_min_bytes and res.actual > ratio_cap:",
        "if False:",
        ZIP_TESTS,
    ),
    ("actual>declared check removed", ZIP, "if res.actual > raw.usize:", "if False:", ZIP_TESTS),
    ("streamed cap removed", ZIP, "if res.actual > cap:", "if False:", ZIP_TESTS),
    (
        "local/central name check removed",
        ZIP,
        "if local_name != raw.raw_name:",
        "if False:",
        ZIP_TESTS,
    ),
    ("local/central method check removed", ZIP, "if method != raw.method:", "if False:", ZIP_TESTS),
    ("overlap detection removed", ZIP, "if cur[0] < prev[1]:", "if False:", ZIP_TESTS),
    (
        "entry-count limit removed",
        ZIP,
        "if n_total > self.lim.max_entries:",
        "if False:",
        ZIP_TESTS,
    ),
    (
        "central-directory size limit removed",
        ZIP,
        "if cd_size > self.lim.max_central_directory_bytes:",
        "if False:",
        ZIP_TESTS,
    ),
    (
        "EOCD comment-length consistency removed",
        ZIP,
        "if pos + 22 + comment_len == len(tail):",
        "if True:",
        ZIP_TESTS,
    ),
    (
        "name/extra length limit removed",
        ZIP,
        "if n_len > self.lim.max_name_bytes or x_len > self.lim.max_extra_bytes:",
        "if False:",
        ZIP_TESTS,
    ),
    (
        "encrypted entries read anyway",
        ZIP,
        "encrypted = bool(raw.flags & 0x2041) or raw.method == _AES_METHOD",
        "encrypted = False",
        ZIP_TESTS,
    ),
    (
        "unsupported method decompressed",
        ZIP,
        "elif raw.method not in _SUPPORTED_METHODS:",
        "elif False:",
        ZIP_TESTS,
    ),
    (
        "time budget disabled",
        ZIP,
        "if self.deadline is not None and self.clock() > self.deadline:",
        "if False:",
        ZIP_TESTS,
    ),
    ("CRC never failing", ZIP, "res.crc_ok = crc == raw.crc", "res.crc_ok = True", ZIP_TESTS),
    ("data-past-area check removed", ZIP, "if data_end > cd_off:", "if False:", ZIP_TESTS),
    (
        "total budget ignored",
        ZIP,
        "elif budget_hit or total_out >= self.lim.max_total_bytes:",
        "elif False:",
        ZIP_TESTS,
    ),
    (
        "parent-directory segment not flagged",
        ZIP,
        '".." in re.split',
        '"....." in re.split',
        ZIP_TESTS,
    ),
    ("special entries not detected", ZIP, "if fmt in labels:", "if False:", ZIP_TESTS),
    (
        "ZIP64 not handled",
        ZIP,
        "if 0xFFFF in (n_total, n_disk) or 0xFFFFFFFF in (cd_size, cd_off):",
        "if False:",
        ZIP_TESTS,
    ),
    (
        "containment: reparse/dir check removed (Windows)",
        SAFEFS,
        "if info.attributes & (_ATTR_REPARSE | _ATTR_DIRECTORY):",
        "if False:",
        ["tests/test_safefs.py"],
    ),
    (
        "containment: final-path check removed (Windows)",
        SAFEFS,
        "if actual is None or os.path.normcase(actual) != os.path.normcase(target):",
        "if actual is None:",
        ["tests/test_safefs.py"],
    ),
    (
        "containment: unsupported platform allowed",
        SAFEFS,
        "if not containment_supported():",
        "if False:",
        ["tests/test_safefs.py"],
    ),
    # ---- M6 additions: output safety, links, reports, configuration, hashing, CLI ----------------
    (
        "output: protected-location check removed",
        SAFEOUT,
        "_check_protected(parent, final_abs, protected)",
        "pass",
        OUT_TESTS,
    ),
    (
        "output: inside-the-scanned-directory test disabled",
        SAFEOUT,
        "if _inside(parent, item):",
        "if False:",
        OUT_TESTS,
    ),
    (
        "output: existing-path pre-check removed",
        SAFEOUT,
        "if os.path.lexists(final_abs):",
        "if False:",
        OUT_TESTS,
    ),
    (
        "output: Windows publish replaces instead of refusing",
        SAFEOUT,
        "os.rename(tmp_path, final_path)  # fails if final_path exists on Windows",
        "os.replace(tmp_path, final_path)",
        OUT_TESTS,
    ),
    (
        "directory: child symlinks followed",
        DIRSRC,
        "st = child.stat(follow_symlinks=False)",
        "st = child.stat(follow_symlinks=True)",
        DIR_TESTS,
    ),
    (
        "directory: symlink classification removed",
        DIRSRC,
        "if stat.S_ISLNK(st.st_mode):",
        "if False:",
        DIR_TESTS,
    ),
    (
        "directory: reparse-point classification removed",
        DIRSRC,
        'if getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT:',
        "if False:",
        DIR_TESTS,
    ),
    ("text report: sanitiser disabled", TEXT, "if ch.isprintable():", "if True:", REPORT_TESTS),
    (
        "markdown: code-span fence not longer than the longest backtick run",
        MARKDOWN,
        'fence = "`" * (longest + 1)',
        'fence = "`" * max(longest, 1)',
        REPORT_TESTS,
    ),
    (
        "manifest: nesting guard removed",
        MANIFEST,
        "    _check_nesting(text)",
        "    pass",
        ["tests/test_manifest.py"],
    ),
    (
        "manifest: nesting limit weakened",
        MANIFEST,
        "MAX_NESTING = 8",
        "MAX_NESTING = 80",
        ["tests/test_manifest.py"],
    ),
    (
        "config: ceilings not enforced (integers)",
        CONFIG,
        "if not low <= value <= high:",
        "if False:",
        ["tests/test_config_file.py"],
    ),
    (
        "hashing: total byte budget ignored",
        HASHING,
        "elif spent + size > cfg.hash_total_bytes:",
        "elif False:",
        ["tests/test_m3_rules.py", "tests/test_manifest.py", "tests/test_manifest_generate.py"],
    ),
    (
        "hashing: per-file limit ignored",
        HASHING,
        "elif size > cfg.hash_max_bytes:",
        "elif False:",
        ["tests/test_m3_rules.py", "tests/test_manifest.py", "tests/test_manifest_generate.py"],
    ),
    (
        "BQ204: hash comparison removed",
        RULES_MANIFEST,
        "if size == e.size and digest is not None and digest != e.sha256:",
        "if False:",
        ["tests/test_manifest.py", "tests/test_rule_catalogue.py"],
    ),
    (
        "BQ004: .env no longer sensitive",
        FILES,
        '".env", ".env.*", "*.pem"',
        '".envx", ".env.*", "*.pem"',
        ["tests/test_rules.py", "tests/test_rule_catalogue.py"],
    ),
    (
        "BQ001: py.typed exemption removed",
        FILES,
        '"__init__.py", "py.typed"',
        '"__init__.py"',
        ["tests/test_rules.py"],
    ),
    (
        "gate: incomplete inspection ignored",
        REPORT_DATA,
        "or (require_complete and not result.complete)",
        "or False",
        ["tests/test_reports.py", "tests/test_report_cli.py", "tests/test_cli.py"],
    ),
    (
        "cli: report output not protected from the scanned input",
        CLI,
        'write_new_file(args.output, report.encode("utf-8"), protected=[args.path])',
        'write_new_file(args.output, report.encode("utf-8"), protected=[])',
        ["tests/test_report_cli.py"],
    ),
    (
        "cli: closed pipe treated as an internal error again",
        CLI,
        "except BrokenPipeError:",
        "except ZeroDivisionError:",
        ["tests/test_cli_robustness.py"],
    ),
    (
        "cli: Ctrl-C handler removed",
        CLI,
        "except KeyboardInterrupt:",
        "except ZeroDivisionError:",
        ["tests/test_cli_robustness.py"],
    ),
]


def main() -> int:
    survivors = 0
    wanted = [a.lower() for a in sys.argv[1:]]  # optional: only mutants whose label contains one
    selected = [m for m in MUTANTS if not wanted or any(w in m[0].lower() for w in wanted)]
    for label, rel, old, new, tests in selected:
        path = ROOT / rel
        original = path.read_text(encoding="utf-8")
        if old not in original:
            print(f"?? PATTERN NOT FOUND  {label}")
            survivors += 1
            continue
        path.write_text(original.replace(old, new, 1), encoding="utf-8")
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", *tests],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
                timeout=600,
            )
        finally:
            path.write_text(original, encoding="utf-8")
        killed = proc.returncode != 0
        survivors += 0 if killed else 1
        print(f"{'killed  ' if killed else 'SURVIVED'}  {label}")
    print(f"\n{len(selected) - survivors}/{len(selected)} mutants killed")
    return 1 if survivors else 0


if __name__ == "__main__":
    raise SystemExit(main())
