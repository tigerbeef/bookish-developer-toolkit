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
]


def main() -> int:
    survivors = 0
    for label, rel, old, new, tests in MUTANTS:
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
    print(f"\n{len(MUTANTS) - survivors}/{len(MUTANTS)} mutants killed")
    return 1 if survivors else 0


if __name__ == "__main__":
    raise SystemExit(main())
