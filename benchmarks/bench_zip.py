"""Reproducible ZIP scan measurements. Generates synthetic archives in a temp dir; run manually.

    python benchmarks/bench_zip.py

Reports wall-clock time and Python-level peak memory (tracemalloc). It does not measure
process RSS, and results depend heavily on the machine; treat them as indicative only.
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests.zipbuilder import Member, build_zip

from bookish_qa.scanner import scan_zip


def measure(label: str, path: Path) -> None:
    tracemalloc.start()
    start = time.perf_counter()
    result = scan_zip(path)
    elapsed = time.perf_counter() - start
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    rules = sorted({f.rule_id for f in result.findings})
    print(
        f"{label:<44} size={path.stat().st_size / 1e6:9.2f} MB  entries={len(result.inventory.entries):6d}"
        f"  time={elapsed:7.3f}s  peak_py_mem={peak / 1e6:7.2f} MB  rules={','.join(rules) or '-'}"
    )


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        cases: list[tuple[str, bytes]] = [
            (
                "10,000 small entries (at the entry limit)",
                build_zip([Member(f"d/f{i}.txt", b"hi %d" % i) for i in range(10_000)]),
            ),
            (
                "single 100 MB incompressible, STORED",
                build_zip([Member("big.bin", os.urandom(100_000_000), method=0)]),
            ),
            (
                "single 1.9 GB zeros, deflate (ratio abort)",
                build_zip([Member("bomb.bin", b"\x00" * 1_900_000_000)]),
            ),
            (
                "single 400 MB mixed text, deflate",
                build_zip(
                    [
                        Member(
                            "t.txt",
                            (b"lorem ipsum dolor sit amet " * 40 + os.urandom(64)) * 140_000,
                        )
                    ]
                ),
            ),
        ]
        for label, data in cases:
            p = root / "bench.zip"
            p.write_bytes(data)
            measure(label, p)
            p.unlink()


if __name__ == "__main__":
    main()
