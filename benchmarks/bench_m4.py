"""M4 measurements: manifest generation/verification at scale, glob limits, hashing budget.

Run from the repository root:  .venv/Scripts/python benchmarks/bench_m4.py
Everything happens in a temporary directory; nothing outside it is touched. Numbers are
informational (machine dependent), not pass/fail gates.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import tracemalloc
import zipfile
from dataclasses import replace

from bookish_qa.config import ScanConfig
from bookish_qa.manifest_gen import build_manifest
from bookish_qa.scanner import scan_path


def timed(label: str, fn):  # type: ignore[no-untyped-def]
    trace = not os.environ.get("BENCH_TIME_ONLY")  # tracemalloc inflates run time several-fold
    if trace:
        tracemalloc.start()
    t0 = time.perf_counter()
    out = fn()
    dt = time.perf_counter() - t0
    peak = tracemalloc.get_traced_memory()[1] if trace else 0
    if trace:
        tracemalloc.stop()
    mem = f"peak {peak / 1048576:7.1f} MiB" if trace else "(time only)"
    print(f"{label:58s} {dt:8.2f} s   {mem}")
    return out


def make_tree(root: str, files: int, size: int) -> None:
    for i in range(files):
        d = os.path.join(root, f"d{i % 100:03d}")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, f"f{i:06d}.txt"), "wb") as fh:
            fh.write(f"{i}".encode().ljust(size, b"x"))


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "src")
        n = int(sys.argv[1]) if len(sys.argv) > 1 else 5000  # tracemalloc slows large runs
        make_tree(src, n, 512)
        cfg = ScanConfig()
        data, count = timed(
            f"manifest generate, {n} files x 512 B", lambda: build_manifest(src, cfg)
        )
        man = os.path.join(tmp, "m.json")
        with open(man, "wb") as fh:
            fh.write(data)
        print(f"  manifest size: {len(data) / 1048576:.2f} MiB, {count} entries")
        mcfg = replace(cfg, manifest_path=man)
        res = timed(f"scan --manifest (verify), {n} files", lambda: scan_path(src, mcfg))
        print(f"  findings: {len(res.findings)}  complete: {res.complete}")

        zpath = os.path.join(tmp, "p.zip")
        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
            for i in range(n // 2):
                zf.writestr(f"d{i % 50:02d}/f{i:05d}.txt", f"{i}".ljust(512, "x"))
        zdata, zcount = timed(
            "manifest generate, ZIP n/2 entries", lambda: build_manifest(zpath, cfg)
        )
        zman = os.path.join(tmp, "z.json")
        with open(zman, "wb") as fh:
            fh.write(zdata)
        zres = timed(
            "scan ZIP --manifest (verify)",
            lambda: scan_path(zpath, replace(cfg, manifest_path=zman)),
        )
        print(f"  entries: {zcount}  findings: {len(zres.findings)}  complete: {zres.complete}")

        pats = tuple(f"d{i:03d}/**/*.txt" for i in range(64))
        timed(
            f"glob: 64 patterns x {n} paths (--allow)",
            lambda: scan_path(src, replace(cfg, allowed=pats)),
        )

        # Hashing budget: total bytes read must never exceed the budget.
        big = os.path.join(tmp, "big")
        os.makedirs(big)
        for i in range(10):
            with open(os.path.join(big, f"b{i}.bin"), "wb") as fh:
                fh.write(os.urandom(1_000_000))
        budget = 2_500_000
        r = scan_path(big, replace(cfg, hash_total_bytes=budget))
        unhashed = sum(1 for e in r.inventory.entries if e.unhashed)
        print(f"hash budget {budget} B over 10 x 1 MB: unhashed={unhashed}, complete={r.complete}")

        # Largest accepted manifest: 1,000,000 entries is the limit; measure parse of a 200k one.
        entries = [{"path": f"a/{i:07d}", "size": i, "sha256": "0" * 64} for i in range(100_000)]
        doc = json.dumps(
            {
                "files": entries,
                "hash_algorithm": "sha256",
                "schema": "bookish-qa-manifest",
                "schema_version": 1,
            }
        ).encode()
        from bookish_qa.manifest import parse_manifest

        timed(
            f"parse_manifest, 100k entries ({len(doc) / 1048576:.1f} MiB)",
            lambda: parse_manifest(doc),
        )


if __name__ == "__main__":
    main()
