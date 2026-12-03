"""End-to-end measurements on representative synthetic bundles (M6).

    python benchmarks/bench_m6.py

Each scenario is generated in a temporary directory and scanned in a fresh child process through the
real CLI entry point, so wall-clock time and peak process memory (Windows: PeakWorkingSetSize;
POSIX: ru_maxrss) include interpreter start-up and report rendering. Numbers are machine dependent
and indicative only; they are evidence of order of magnitude, not guarantees. Nothing outside the
temporary directory is touched.
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CHILD = r"""
import contextlib, io, json, sys, time
sys.path.insert(0, sys.argv[1])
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
from bookish_qa import cli
argv = json.loads(sys.argv[2])
before = peak()
buf = io.StringIO()
t = time.perf_counter()
with contextlib.redirect_stdout(buf):
    code = cli.main(argv)
dt = time.perf_counter() - t
print(json.dumps({"seconds": dt, "code": code, "peak": peak(), "before": before, "out": len(buf.getvalue())}))
"""


def measure(label: str, argv: list[str]) -> None:
    proc = subprocess.run(
        [sys.executable, "-c", CHILD, str(ROOT / "src"), json.dumps(argv)],
        capture_output=True,
        text=True,
        check=True,
        env={**os.environ, "PYTHONPATH": ""},
    )
    r = json.loads(proc.stdout.strip().splitlines()[-1])
    print(
        f"{label:<58} exit={r['code']}  time={r['seconds']:6.2f}s  "
        f"peak={r['peak'] / 1e6:7.1f} MB (+{(r['peak'] - r['before']) / 1e6:6.1f})  "
        f"stdout={r['out'] / 1e3:8.1f} kB"
    )


def warm(root: Path) -> None:
    """Read every file once so that host effects on *freshly written* files (on-access scanning,
    indexing) are paid and reported separately from the scan itself. On the development host the
    first read of 4,000 new small files took ~24 s and later reads ~1 s with plain ``read_bytes``."""
    t = time.perf_counter()
    for dirpath, _dirs, names in os.walk(root):
        for name in names:
            with open(os.path.join(dirpath, name), "rb") as fh:
                while fh.read(1 << 20):
                    pass
    print(f"[first read of {root.name}: {time.perf_counter() - t:.1f}s, excluded below]")


def make_ebook_bundle(root: Path) -> int:
    """~300 files, ~120 MB: a few large 'chapters/audio' files, some duplicated, many small ones."""
    root.mkdir()
    total = 0
    for i in range(3):
        data = os.urandom(40 * 1024 * 1024)
        (root / f"audio{i}.bin").write_bytes(data)
        total += len(data)
    (root / "audio0-copy.bin").write_bytes((root / "audio0.bin").read_bytes())  # duplicate
    total += (root / "audio0-copy.bin").stat().st_size
    (root / "text").mkdir()
    for i in range(300):
        (root / "text" / f"chapter{i}.txt").write_text(f"chapter {i}\n" * 200, encoding="utf-8")
    return total


def make_template_pack(root: Path, files: int) -> None:
    root.mkdir()
    for d in range(files // 50):
        folder = root / f"set{d:04d}"
        folder.mkdir()
        for i in range(50):
            body = (f"template {d} item {i}\n" * 80).encode()
            if i == 0 and d % 50 == 0:
                body = b"shared boilerplate\n" * 100  # a few duplicates across sets
            (folder / f"item{i:02d}.txt").write_bytes(body)


def make_zip(path: Path, entries: int) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for i in range(entries):
            zf.writestr(f"pack/set{i // 100:03d}/item{i}.txt", (f"entry {i}\n" * 100))


def make_empty_files(root: Path, files: int) -> None:
    root.mkdir()
    for i in range(files):
        (root / f"empty{i}.txt").touch()


def main() -> None:
    print(
        f"host: {platform.system()} {platform.release()}, Python {platform.python_version()}, "
        f"{os.cpu_count()} logical CPUs"
    )
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        t = time.perf_counter()
        ebook = base / "ebook"
        size = make_ebook_bundle(ebook)
        print(f"[generated ebook bundle: {size / 1e6:.0f} MB in {time.perf_counter() - t:.1f}s]")
        warm(ebook)
        measure("ebook bundle (303+ files, ~160 MB), text", ["scan", str(ebook)])
        measure("ebook bundle, json to stdout", ["scan", str(ebook), "--format", "json"])

        pack = base / "pack"
        make_template_pack(pack, 20_000)
        warm(pack)
        measure("template pack (20,000 files), text", ["scan", str(pack)])
        manifest = base / "pack-manifest.json"
        measure(
            "template pack: manifest generate",
            ["manifest", "generate", str(pack), "--output", str(manifest)],
        )
        measure(
            "template pack: scan --manifest (all files verified)",
            ["scan", str(pack), "--manifest", str(manifest), "--require-complete"],
        )

        zpath = base / "pack.zip"
        make_zip(zpath, 10_000)
        measure("ZIP with 10,000 entries (at the default limit), text", ["scan", str(zpath)])

        empty = base / "empty"
        make_empty_files(empty, 30_000)
        warm(empty)
        for fmt in ("text", "json", "markdown"):
            measure(f"30,000 findings (empty files), {fmt}", ["scan", str(empty), "--format", fmt])


if __name__ == "__main__":
    main()
