"""Release-candidate checks (M6): build, install in a clean environment, use, and self-scan.

    python benchmarks/release_check.py [--dist DIR]

Steps (each prints PASS or FAIL; the exit code is 0 only if all pass):

1. build the wheel and sdist (or reuse ``--dist DIR``) and run ``twine check --strict``;
2. confirm the wheel declares no runtime dependency and contains the report schema;
3. create a fresh virtual environment, install *only the wheel* (``--no-deps``), and confirm that
   nothing but the wheel (plus pip/setuptools tooling) is installed;
4. run the installed CLI: ``--version``, ``--help``, ``schema``, a scan of the clean example bundle,
   a JSON report written with ``--output`` and checked against the packaged schema's required keys,
   and ``manifest generate`` + verification;
5. confirm that importing the installed package loads no networking module;
6. scan the project's own release artefacts with the installed Bookish QA: the wheel (a ZIP) and an
   extracted copy of the sdist (a directory), both with ``--require-complete --fail-on warning``.

Everything is created in a temporary directory. Requires ``build`` and ``twine`` (the ``dev`` extra).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tarfile
import tempfile
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS: list[tuple[str, bool, str]] = []


def run(argv: list[str], **kw: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, check=False, **kw)  # type: ignore[call-overload]


def describe(proc: subprocess.CompletedProcess[str]) -> str:
    """Exit code, stdout and stderr of a command, shortened, for failure diagnostics."""

    def tail(text: str) -> str:
        return " ".join(text.strip().split())[-400:]

    return f"exit {proc.returncode}; stdout: {tail(proc.stdout)!r}; stderr: {tail(proc.stderr)!r}"


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dist", type=Path, help="reuse existing built distributions")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp_name:
        # Resolve links: output safety refuses a parent reached through a symlink (KL-055), and
        # macOS temporary directories live under the /var -> /private/var link.
        tmp = Path(tmp_name).resolve()
        dist = args.dist or tmp / "dist"
        if args.dist is None:
            built = run([sys.executable, "-m", "build", "--outdir", str(dist), str(ROOT)])
            check(
                "build wheel and sdist",
                built.returncode == 0,
                "" if built.returncode == 0 else built.stderr[-300:],
            )
        wheels = sorted(dist.glob("*.whl"))
        sdists = sorted(dist.glob("*.tar.gz"))
        check("one wheel and one sdist present", len(wheels) == 1 and len(sdists) == 1)
        wheel, sdist = wheels[0], sdists[0]
        twine = run([sys.executable, "-m", "twine", "check", "--strict", str(wheel), str(sdist)])
        check("twine check --strict", twine.returncode == 0, twine.stdout.strip()[-120:])

        with zipfile.ZipFile(wheel) as zf:
            names = zf.namelist()
            meta = next(n for n in names if n.endswith("METADATA"))
            metadata = zf.read(meta).decode("utf-8")
        runtime_requires = [
            line
            for line in metadata.split("\n\n")[0].splitlines()
            if line.startswith("Requires-Dist:") and "extra ==" not in line
        ]
        check(
            "wheel declares no runtime dependency",
            not runtime_requires,
            "; ".join(runtime_requires),
        )
        check(
            "wheel contains the report schema",
            "bookish_qa/reporting/report-v1.schema.json" in names,
        )
        check("wheel contains the license", any(n.endswith("licenses/LICENSE") for n in names))
        check(
            "wheel has no tests or docs", not any(n.startswith(("tests/", "docs/")) for n in names)
        )

        env = tmp / "venv"
        venv.EnvBuilder(with_pip=True, clear=True).create(env)
        py = env / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
        cli = env / ("Scripts/bookish-qa.exe" if sys.platform == "win32" else "bin/bookish-qa")
        inst = run([str(py), "-m", "pip", "install", "--no-deps", "--no-cache-dir", str(wheel)])
        check("install wheel into a clean environment", inst.returncode == 0, inst.stderr[-200:])
        listing = json.loads(run([str(py), "-m", "pip", "list", "--format=json"]).stdout)
        extra = sorted(
            p["name"]
            for p in listing
            if p["name"].lower() not in {"pip", "setuptools", "bookish-qa"}
        )
        check("nothing but the wheel is installed", not extra, ", ".join(extra))

        version = run([str(cli), "--version"])
        check(
            "installed CLI --version",
            version.returncode == 0 and "bookish-qa" in version.stdout,
            version.stdout.strip(),
        )
        helped = run([str(cli), "--help"])
        check("installed CLI --help", helped.returncode == 0 and "exit codes" in helped.stdout)
        schema = run([str(cli), "schema"])
        check(
            "installed CLI schema is valid JSON",
            schema.returncode == 0 and json.loads(schema.stdout)["title"] != "",
        )

        bundle = ROOT / "examples" / "clean-bundle"
        config = ROOT / "examples" / "bookish-qa.toml"
        scan = run([str(cli), "scan", str(bundle), "--config", str(config)])
        check("scan clean example bundle (exit 0)", scan.returncode == 0, f"exit {scan.returncode}")
        report = tmp / "report.json"
        out = run([str(cli), "scan", str(bundle), "--format", "json", "--output", str(report)])
        data = json.loads(report.read_text(encoding="utf-8")) if report.exists() else {}
        written = out.returncode == 0 and data.get("schema") == "bookish-qa-report"
        check(
            "JSON report written and well-formed",
            written,
            "" if written else f"{describe(out)}; output exists: {report.exists()}; tmp: {tmp}",
        )
        if written:  # a refusal is only meaningful once the original output provably exists
            original = report.read_bytes()
            again = run(
                [str(cli), "scan", str(bundle), "--format", "json", "--output", str(report)]
            )
            refused = (
                again.returncode == 3
                and "already exists" in again.stderr
                and report.read_bytes() == original
            )
            check(
                "second --output to the same path refused (exit 3, original untouched)",
                refused,
                "" if refused else describe(again),
            )
        else:
            check(
                "second --output to the same path refused (exit 3, original untouched)",
                False,
                "not run: the first output was not written",
            )
        manifest = tmp / "manifest.json"
        gen = run([str(cli), "manifest", "generate", str(bundle), "--output", str(manifest)])
        ver = run(
            [str(cli), "scan", str(bundle), "--manifest", str(manifest), "--require-complete"]
        )
        ok = gen.returncode == 0 and ver.returncode == 0
        check(
            "manifest generate then verify",
            ok,
            "" if ok else f"generate: {describe(gen)} | verify: {describe(ver)} | tmp: {tmp}",
        )

        probe = (
            "import sys, bookish_qa.cli; "
            "bad = [m for m in ('socket', 'ssl', 'http', 'urllib.request', 'ftplib', 'smtplib', 'requests') if m in sys.modules]; "
            "print(','.join(bad))"
        )
        mods = run([str(py), "-I", "-c", probe])
        check(
            "importing the CLI loads no networking module",
            mods.returncode == 0 and mods.stdout.strip() == "",
            mods.stdout.strip(),
        )

        strict = ["--require-complete", "--fail-on", "warning"]
        wheel_scan = run([str(cli), "scan", str(wheel), *strict])
        check(
            "self-scan of the wheel (exit 0)",
            wheel_scan.returncode == 0,
            wheel_scan.stdout.strip().splitlines()[-1]
            if wheel_scan.stdout
            else wheel_scan.stderr.strip(),
        )
        unpacked = tmp / "sdist"
        unpacked.mkdir()
        with tarfile.open(sdist) as tf:
            # Extract by hand (the ``filter`` argument needs Python 3.11.4+): regular files and
            # directories only, and nothing that would land outside ``unpacked``.
            for member in tf.getmembers():
                target = (unpacked / member.name).resolve()
                if not target.is_relative_to(unpacked.resolve()):
                    raise SystemExit(f"refused: unsafe sdist member {member.name!r}")
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif member.isfile():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    source = tf.extractfile(member)
                    assert source is not None
                    target.write_bytes(source.read())
        sdist_scan = run([str(cli), "scan", str(next(unpacked.iterdir())), *strict])
        last = (
            sdist_scan.stdout.strip().splitlines()[-1]
            if sdist_scan.stdout
            else sdist_scan.stderr.strip()
        )
        check("self-scan of the unpacked sdist (exit 0)", sdist_scan.returncode == 0, last)
        if sdist_scan.returncode != 0:
            print(sdist_scan.stdout)
    failed = [name for name, ok, _ in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
