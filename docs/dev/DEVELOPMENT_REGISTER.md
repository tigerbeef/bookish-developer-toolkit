# Development register

Chronological record of changes. One row per change set. Evidence links point to
`docs/dev/qa-evidence/`.

| ID | Date | Milestone | Change | Evidence |
|---|---|---|---|---|
| DR-0001 | 2026-12-01 | M0 | Cloned existing `tigerbeef/bookish-developer-toolkit` (history preserved: `02b5a44 Initial commit`); created local branch `m0/scaffold`. Original `README.md` heading and tagline and the MIT `LICENSE` are retained unmodified (README extended below the original lines). | [M0](qa-evidence/M0.md) |
| DR-0002 | 2026-12-01 | M0 | Verified PyPI name availability (HTTP 404 for `bookish-qa`, `bookish_qa`, `bookish-developer-toolkit`, `bookishqa`). Name chosen: `bookish-qa`. Not reserved or published. | [M0](qa-evidence/M0.md) |
| DR-0003 | 2026-12-01 | M0 | Competitive analysis rebuilt from primary docs; earlier chat claims corrected. | `docs/research/competitive-analysis.md` |
| DR-0004 | 2026-12-01 | M0 | Scaffold: `pyproject.toml` (hatchling, zero runtime deps), `src/bookish_qa` CLI skeleton, tests, tooling config, `.gitignore`/`.gitattributes`/`.editorconfig`. | [M0](qa-evidence/M0.md) |
| DR-0005 | 2026-12-01 | M0 | CI workflow (lint, types, 3 OS × 4 Python versions, build + `twine check`; no publishing), Dependabot, PR/issue templates. | [M0](qa-evidence/M0.md) |
| DR-0006 | 2026-12-01 | M0 | Design docs: architecture, threat model (archive limits R-01..R-09, output safety O-01..O-07). Registers created. | — |
| DR-0007 | 2026-12-01 | M0 | Tripwire tests: no network-module imports; no credential-like files/strings in repo. | [M0](qa-evidence/M0.md) |
| DR-0008 | 2026-12-01 | M0 | M0 committed locally as `4a4b0fd` on `m0/scaffold` using a repository-local identity (`tigerbeef`, GitHub noreply email; user-approved). Global git config untouched. Nothing pushed. | `git log` |
| DR-0009 | 2026-12-01 | M1 | Branch `m1/directory-scanner` (from M0 commit). Models, config, errors, `DirSource`, rules BQ001/002/004/009/010, scanner, text renderer, `scan` CLI. | [M1](qa-evidence/M1.md) |
| DR-0010 | 2026-12-01 | M1 | Tests: 128 passing (3 platform skips), 99% coverage; read-only guard, snapshots, hostile-input, junction/symlink, privacy and mutation checks. | [M1](qa-evidence/M1.md) |
| DR-0011 | 2026-12-01 | M1 | Defect fixed: missing scan root message. Environment issue documented: pytest temp cleanup on Windows (KL-014). | [M1](qa-evidence/M1.md) |
| DR-0012 | 2026-12-01 | M1 | Docs: `docs/rules.md` (implemented vs planned), architecture/threat-model status, registers updated. | — |
| DR-0013 | 2026-12-01 | M1 | Pre-publication audit (history, detect-secrets, paths, identity, license); Actions pinned to SHAs. Cloud-placeholder files are no longer opened. | [audit](qa-evidence/pre-publication-audit.md) |
| DR-0014 | 2026-12-01 | M1 | Pushed `m0/scaffold` and `m1/directory-scanner` (authorized). CI first run green; stricter POSIX skip check added; 3 workflow iterations needed (YAML error, then skip policy). | [CI](qa-evidence/ci-m1.md) |
| DR-0015 | 2026-12-01 | M2 | Branch `m2/zip-source`: ZipSource, rules BQ100-BQ108, hostile fixtures, fuzz tests, benchmark script. Not pushed. | [M2](qa-evidence/M2.md) |
| DR-0016 | 2026-12-02 | M2-hardening | Completeness model, `--require-complete`, time budget, unsupported-feature and directory-CRC strictness, encryption flags. | [hardening](qa-evidence/M2-hardening.md) |
| DR-0017 | 2026-12-02 | M2-hardening | `safefs` contained reads (KL-015); differential tests vs `zipfile`; mutation check (22/22); process-memory benchmark; ratio review. | [hardening](qa-evidence/M2-hardening.md) |
| DR-0018 | 2026-12-02 | M2-hardening | macOS CI failure (unsorted rglob in tripwire test) fixed; `m2/zip-source` pushed under explicit authorization. | [hardening](qa-evidence/M2-hardening.md) |
| DR-0019 | 2026-12-02 | M3 | Branch `m3/file-rules` (from the M2 hardening head): BQ003/005/006/007/008, glob matcher, hashing stage, ZIP SHA-256 from the verified stream, CLI `--require/--allow/--max-file-size`. Not pushed. | [M3](qa-evidence/M3.md) |
| DR-0020 | 2026-12-02 | M3-closing | M3 CI: run 46869593332 attempt 2 green 14/14 (attempt 1: macOS 3.12 runner cancellation, rerun by the user). Closing review: hashing now detects files changed mid-read (ADR-030); glob complexity measured; exit-code tests; targeted mutation pass 25 mutants / 4 survivors. Local only, not pushed. | [M3](qa-evidence/M3.md) |
| DR-0021 | 2026-12-02 | M4 | Branch `m4/config-manifest` (from the verified M3 commit): TOML config, manifest schema/validation/generation, BQ200-BQ206, `safeout`, KL-049/KL-050 resolved. | [M4](qa-evidence/M4.md) |
| DR-0022 | 2026-12-02 | M4-closing | Pushed under explicit authorization (5236266, 8670c22, 513bafd). CI fixes: skip-policy regex; Python 3.14 json no longer raises RecursionError. Run 47002773356 14/14 green. Added explicit manifest nesting limit (ADR-038), KL-054 updated with CI evidence, KL-061. | [M4](qa-evidence/M4.md) |
| DR-0023 | 2026-12-02 | M4-closed | M4 closed: run 47003605252 on 5e7d0b3 14/14 green (including the build job); explicit manifest nesting limit (ADR-038); privacy and secrets audit clean (tracked files and full history). | [M4](qa-evidence/M4.md) |
| DR-0024 | 2026-12-02 | M5 | Branch `m5/reporting-cli` (from 5e7d0b3): JSON report v1 + schema, Markdown report, `--format`, `--output`, `schema` command, CLI help, ADR-039..042, KL-062..067. Local only, not pushed. | [M5](qa-evidence/M5.md) |
| DR-0025 | 2026-12-02 | M6 | Branch `m6/release-readiness` (from CI-verified 1c9806f): full audit of M0-M5; 26-rule catalogue test; D-1 (closed pipe), D-2 (Ctrl-C), D-3 (`py.typed` BQ001), D-4..D-6 (doc drift) fixed with regression tests; version 0.1.0; examples, docs, `release_check.py`, `bench_m6.py`, `audit_fuzz.py`; CI `installed` job added (unverified, KL-070). ADR-043..049. | [M6](qa-evidence/M6.md) |
| DR-0026 | 2026-12-02 | M6-mutation | Mutation check extended 22 to 43 mutants. First full run 40/43; survivors (existing-path pre-check, symlink classification, nesting limit) were weak tests, not code defects; three tests added; final full run 43/43. | [M6](qa-evidence/M6.md) |
| DR-0027 | 2026-12-02 | M6-closing | Final gates on restored source: 854 passed / 10 skipped, 93.88 % coverage, ruff/format/mypy clean, wheel + sdist built, twine strict pass, clean-venv `release_check` 18/18, fuzz 9,000 inputs no unexpected outcome, privacy/secrets/proprietary audit clean. Release docs in `docs/release/`. Committed locally; not pushed. | [M6](qa-evidence/M6.md) |
| DR-0028 | 2026-12-02 | M6-CI | M6 CI run 47029487155 (032836f): 18/20; both macOS `installed` jobs failed. Root cause: unresolved `/var` temp path refused by output safety (KL-055), plus a refusal check that passed for the wrong reason. Fixed in the harness (5b6705a): run 47030058359 20/20. Further hardening: diagnostics, strict overwrite check, regression test, ADR-050, KL-073. No product or security code changed. | [M6](qa-evidence/M6.md) |
