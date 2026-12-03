"""Audit campaign: mutate valid inputs and check that nothing but documented outcomes occurs.

    python benchmarks/audit_fuzz.py [ITERATIONS] [SEED]

For ZIP archives, TOML configuration files and JSON manifests, random byte-level mutations of valid
inputs are fed to the scanner. Allowed outcomes: a ScanResult or a ``BookishError`` (exit 2/3 in the
CLI). Anything else (any other exception, a hang beyond a bound, or a file created by the scan) is a
defect. This is a randomised smoke campaign, not a proof; the seed is printed so a failure can be
reproduced. Inputs are generated here; nothing is read from outside the temporary directory.
"""

from __future__ import annotations

import json
import random
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from tests.zipbuilder import Member, build_zip  # noqa: E402

from bookish_qa.config import ConfigError  # noqa: E402
from bookish_qa.config_file import load_config  # noqa: E402
from bookish_qa.errors import BookishError  # noqa: E402
from bookish_qa.scanner import scan_path  # noqa: E402

MAX_SECONDS = 10.0


def mutate(data: bytes, rng: random.Random) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randint(1, 6)):
        kind = rng.randrange(5)
        if not buf:
            buf.append(rng.randrange(256))
        i = rng.randrange(len(buf))
        if kind == 0:
            buf[i] = rng.randrange(256)
        elif kind == 1:
            buf[i] ^= 1 << rng.randrange(8)
        elif kind == 2:
            del buf[i : i + rng.randint(1, 8)]
        elif kind == 3:
            buf[i:i] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        else:
            buf = buf[: rng.randint(0, len(buf))]
    return bytes(buf)


def main() -> int:
    iterations = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else random.SystemRandom().randrange(1 << 30)
    rng = random.Random(seed)
    print(f"seed={seed} iterations_per_family={iterations}")
    base_zip = build_zip(
        [
            Member("a/readme.txt", b"hello world" * 20),
            Member("a/b/data.bin", bytes(range(256)) * 8, method=0),
            Member("empty.txt", b""),
            Member("dup1.txt", b"same content"),
            Member("dup2.txt", b"same content"),
        ]
    )
    base_toml = "\n".join(
        [
            "schema_version = 1",
            "[scan]",
            'fail_on = "warning"',
            "require_complete = true",
            "[files]",
            'required = ["README.md"]',
            'allowed = ["**/*.txt"]',
            'max_file_size = "1M"',
            "[archive]",
            "max_entries = 1000",
            "[rules.severity]",
            'BQ001 = "error"',
            'BQ002 = "off"',
            "",
        ]
    ).encode()
    base_manifest = json.dumps(
        {
            "files": [{"path": "a.txt", "size": 3, "sha256": "0" * 64}],
            "hash_algorithm": "sha256",
            "schema": "bookish-qa-manifest",
            "schema_version": 1,
        }
    ).encode()
    problems: list[str] = []
    counts = {"zip": [0, 0, 0], "toml": [0, 0, 0], "manifest": [0, 0, 0]}  # ok, rejected, bad
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        (work / "product").mkdir()
        (work / "product" / "a.txt").write_bytes(b"abc")
        for family in ("zip", "toml", "manifest"):
            for n in range(iterations):
                base = {"zip": base_zip, "toml": base_toml, "manifest": base_manifest}[family]
                blob = mutate(base, rng)
                f = work / f"in_{family}.bin"
                f.write_bytes(blob)
                start = time.monotonic()
                try:
                    if family == "zip":
                        scan_path(f)
                    elif family == "toml":
                        load_config(str(f))
                    else:
                        from dataclasses import replace

                        from bookish_qa.config import ScanConfig

                        scan_path(work / "product", replace(ScanConfig(), manifest_path=str(f)))
                    counts[family][0] += 1
                except (BookishError, ConfigError):
                    counts[family][1] += 1
                except Exception as exc:
                    counts[family][2] += 1
                    problems.append(f"{family}#{n}: {type(exc).__name__}: {exc!s:.120}")
                    (work / f"crash_{family}_{n}.bin").write_bytes(blob)
                if time.monotonic() - start > MAX_SECONDS:
                    problems.append(f"{family}#{n}: slow ({time.monotonic() - start:.1f}s)")
        stray = sorted(
            p.name
            for p in work.iterdir()
            if p.name not in {"product"} and not p.name.startswith(("in_", "crash_"))
        )
        if stray:
            problems.append(f"unexpected files created: {stray}")
        for family, (ok, rejected, bad) in counts.items():
            print(f"{family:9} ok={ok:5} rejected={rejected:5} unexpected={bad}")
        if problems:
            print("PROBLEMS:")
            for p in problems[:30]:
                print(" ", p)
            return 1
    print("no unexpected outcome")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
