# Milestone checklist

Work proceeds one milestone at a time; each ends with a stop for maintainer approval.
No push, PyPI publish or public release happens without explicit authorization.

## M0 — Scaffold, CI, registers (complete, approved, committed locally)
- [x] Use existing repository; preserve README, MIT license and history
- [x] Verify PyPI name availability
- [x] Competitive analysis from primary documentation
- [x] `pyproject.toml`, `src/` layout, CLI skeleton (`--version`)
- [x] Lint (ruff), types (mypy strict), tests (pytest, 90% coverage floor)
- [x] CI workflow (3 OS × Python 3.11–3.14, build + twine check; no publish)
- [x] Threat model with archive limits and output-safety requirements
- [x] Registers: development, decision log, known limitations, QA evidence
- [ ] CI verified on GitHub (blocked: requires push, not authorized)

## M1 — Models, DirSource, inventory, text report (approved; CI green on Windows/macOS/Linux, Python 3.11-3.14)
- [x] `Entry`/`Inventory`/`Finding`/`ScanResult` models; `DirSource` never follows child links
- [x] Windows junction / reparse-point detection (verified by an executed test on Windows)
- [x] Rules BQ001, BQ002, BQ004, BQ009, BQ010 ([rules.md](../rules.md))
- [x] Per-entry handling of permission errors, unreadable/vanished/changed entries (no crash)
- [x] Text renderer with terminal-injection-safe output; no absolute paths
- [x] `bookish-qa scan PATH [--fail-on]`; exit codes 0/1/2/3 wired
- [x] Read-only proof: before/after snapshots, strict `read_only_guard`, static tripwires
- [x] Mutation spot-checks of safety code
- [x] Linux/macOS/Windows x Python 3.11-3.14 CI matrix green (run 46809455788, commit 828c50f)
- [ ] Known gap: POSIX fd-based traversal to close the parent-swap TOCTOU race (see KL-015)

## M2 — ZipSource and archive safety
- [ ] EOCD pre-flight (R-01), streamed limits (R-02..R-04), metadata limits (R-05), overlap (R-06)
- [ ] Rules BQ100–BQ111; synthetic hostile-archive generators (no committed archives)

## M3 — File rules, duplicates, portability
- [x] BQ005 (size prefilter + streamed SHA-256 via `safefs`; ZIP hashes from the verified stream)
- [x] BQ003, BQ006, BQ007 as opt-in rules (CLI flags now, TOML in M4)
- [x] BQ008 portability; glob matcher; incomplete reporting for unhashed files
- [x] CI for M3: run 46869593332, attempt 2, 14/14 jobs green on a9099b7 (attempt 1 had one runner-side cancellation; see qa-evidence/M3.md)
- [x] Closing review: files modified during hashing (hardened), containment, glob limits, exit codes, targeted mutation check, residual limitations
- [x] dbe84a4 (closing review) CI: run 46941693098, 14/14 green; M3 closed

## M4 — Config and manifest
- [x] TOML config (strict schema, ceilings, pattern limits); manifest schema + BQ200–BQ206; `manifest generate`
- [x] Output-safety rules O-01..O-08 implemented and tested (Windows locally; POSIX branch pending CI, KL-054)
- [x] KL-049 and KL-050 resolved
- [x] CI for M4: run 47002773356 on 513bafd, 14/14 jobs green (3 OS x Python 3.11-3.14, lint/type-check, distribution build). Earlier runs 46961767815 (skip-policy regex) and 46963015714 (Python 3.14 deep-nesting test) failed and were fixed.
- [x] Closing review: explicit manifest nesting limit (ADR-038), output-safety/hashing-budget/incompleteness re-review, privacy and secrets audit

## M5 — Reports and CLI
- [x] JSON report (schema v1, packaged, `bookish-qa schema`) and Markdown report; one report model; single gate definition
- [x] `--format` and `--output` (safe, never overwrites); help with examples and exit codes; `docs/reports.md`, `docs/cli.md`
- [x] Golden files, schema, property, regression, security and CLI tests; targeted mutation pass (qa-evidence/M5.md)
- [x] Committed locally on `m5/reporting-cli`, cut from the CI-verified M4 commit 5e7d0b3
- [x] CI for M5 (run 47017073565 on ed5d411: 14/14 jobs passed; 3 OS x Python 3.11-3.14, lint/type-check, build)

## M6 — Hardening and docs
- [ ] README/user docs, self-scan in CI, cross-platform evidence, v0.1.0 candidate (not released)

## M2 — ZipSource and archive rules BQ100-BQ108 (complete locally; not pushed; awaiting approval)
- [x] `ZipSource` with own bounded central-directory parser (no `zipfile`)
- [x] EOCD pre-flight (entry count, central-directory size, comment), ZIP64, split-archive rejection
- [x] Streamed limits: per-entry, total, ratio; 64 KiB chunks; memory-bound test
- [x] STORED/DEFLATE only; other methods reported
- [x] Local/central header agreement, offsets, overlapping-entry detection
- [x] Rules BQ100-BQ108; nested archives never opened; links/special entries never read
- [x] Synthetic fixtures generated at test time; fuzz/property tests; resource-limit tests
- [x] `scan` dispatches directory vs ZIP; exit codes unchanged
- [x] CI on M2 (see qa-evidence/M2-hardening.md)
- [x] R-09 wall-clock budget (implemented in hardening)

### M2 hardening checkpoint
- [x] Completeness model, differential tests, safefs (KL-015 partial), time budget, process-memory and ratio review, mutation check
- [ ] M3 not started; awaiting explicit approval
