"""Process-level memory and time for ZIP scans, each in a fresh child process.

    python benchmarks/bench_process_memory.py

Reports peak resident memory (Windows: PeakWorkingSetSize; POSIX: ru_maxrss) of the *child*
before and after the scan, so the delta isolates the scan. This is process memory, unlike
``tracemalloc`` (Python allocations only). Archives are synthetic and built in a temp dir.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests.zipbuilder import Member, build_zip

CHILD = r"""
import json, sys, time
sys.path.insert(0, sys.argv[3])
def peak():
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes
        class PMC(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                        ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
        pmc = PMC(); pmc.cb = ctypes.sizeof(pmc)
        k = ctypes.WinDLL("kernel32"); p = ctypes.WinDLL("psapi")
        k.GetCurrentProcess.restype = wintypes.HANDLE
        p.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(PMC), wintypes.DWORD]
        p.GetProcessMemoryInfo(k.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb)
        return pmc.PeakWorkingSetSize
    import resource
    r = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return r if sys.platform == "darwin" else r * 1024
from bookish_qa.config import ScanConfig, ZipLimits
from bookish_qa.scanner import scan_zip
limits = ZipLimits(**json.loads(sys.argv[2]))
before = peak()
t = time.perf_counter()
res = scan_zip(sys.argv[1], ScanConfig(zip_limits=limits))
dt = time.perf_counter() - t
after = peak()
print(json.dumps({"seconds": dt, "peak_before": before, "peak_after": after,
                  "rules": sorted({f.rule_id for f in res.findings}), "complete": res.complete,
                  "streamed": sum((e.archive.actual_size or 0) for e in res.inventory.entries if e.archive)}))
"""


def zeros_member(name: str, size: int, declared: int | None = None) -> Member:
    comp = zlib.compressobj(6, zlib.DEFLATED, -15)
    chunk = b"\x00" * (1 << 20)
    parts: list[bytes] = []
    crc = 0
    remaining = size
    while remaining:
        n = min(remaining, len(chunk))
        parts.append(comp.compress(chunk[:n]))
        crc = zlib.crc32(chunk[:n], crc)
        remaining -= n
    parts.append(comp.flush())
    return Member(
        name,
        b"",
        raw_compressed=b"".join(parts),
        crc=crc,
        declared_size=size if declared is None else declared,
    )


def run(label: str, data: bytes, limits: dict[str, object]) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "bench.zip"
        path.write_bytes(data)
        out = subprocess.run(
            [
                sys.executable,
                "-c",
                CHILD,
                str(path),
                json.dumps(limits),
                str(Path(__file__).resolve().parents[1] / "src"),
            ],
            capture_output=True,
            text=True,
            check=True,
            env={**os.environ, "PYTHONPATH": ""},
        )
    r = json.loads(out.stdout)
    delta = (r["peak_after"] - r["peak_before"]) / 1e6
    print(
        f"{label:<52} archive={len(data) / 1e6:8.2f} MB  streamed={r['streamed'] / 1e6:9.1f} MB  "
        f"time={r['seconds']:6.2f}s  peak_rss={r['peak_after'] / 1e6:7.1f} MB (+{delta:6.1f})  "
        f"complete={r['complete']}  rules={','.join(r['rules']) or '-'}"
    )


def main() -> None:
    big = {
        "max_entry_bytes": 2**40,
        "max_total_bytes": 2**40,
        "max_ratio": 10**9,
        "max_seconds": None,
    }
    run(
        "10,000 small entries",
        build_zip([Member(f"d/f{i}.txt", b"hi %d" % i) for i in range(10_000)]),
        {},
    )
    run(
        "500 MB incompressible STORED, full stream",
        build_zip([Member("b.bin", os.urandom(500_000_000), method=0)]),
        {},
    )
    run(
        "800 MB zeros deflate, ratio limit on (default)",
        build_zip([zeros_member("z", 800_000_000)]),
        {},
    )
    run(
        "800 MB zeros deflate, ratio+size limits off",
        build_zip([zeros_member("z", 800_000_000)]),
        big,
    )
    run(
        "header lies (10 B) over 800 MB zeros",
        build_zip([zeros_member("z", 800_000_000, declared=10)]),
        {},
    )
    run(
        "1.5 GB zeros x2, default total budget 2 GiB",
        build_zip([zeros_member("a", 900_000_000), zeros_member("b", 900_000_000)]),
        {"max_ratio": 10**9},
    )


if __name__ == "__main__":
    main()
