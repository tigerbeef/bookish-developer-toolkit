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

## M1 — Models, DirSource, inventory, text report (complete locally, awaiting approval)
- [x] `Entry`/`Inventory`/`Finding`/`ScanResult` models; `DirSource` never follows child links
- [x] Windows junction / reparse-point detection (verified by an executed test on Windows)
- [x] Rules BQ001, BQ002, BQ004, BQ009, BQ010 ([rules.md](../rules.md))
- [x] Per-entry handling of permission errors, unreadable/vanished/changed entries (no crash)
- [x] Text renderer with terminal-injection-safe output; no absolute paths
- [x] `bookish-qa scan PATH [--fail-on]`; exit codes 0/1/2/3 wired
- [x] Read-only proof: before/after snapshots, strict `read_only_guard`, static tripwires
- [x] Mutation spot-checks of safety code
- [ ] POSIX-only and Python 3.12–3.14 / Linux / macOS verification (needs CI run; not authorized)
- [ ] Known gap: POSIX fd-based traversal to close the parent-swap TOCTOU race (see KL-015)

## M2 — ZipSource and archive safety
- [ ] EOCD pre-flight (R-01), streamed limits (R-02..R-04), metadata limits (R-05), overlap (R-06)
- [ ] Rules BQ100–BQ111; synthetic hostile-archive generators (no committed archives)

## M3 — File rules, duplicates, portability
- [ ] BQ003, BQ005 (size prefilter + streamed SHA-256), BQ006, BQ007, BQ008

## M4 — Config and manifest
- [ ] TOML config (strict schema); manifest schema + BQ200–BQ206; `manifest generate`
- [ ] Output-safety rules O-01..O-07 implemented and tested

## M5 — Reports and CLI
- [ ] JSON schema + Markdown renderer; golden-file tests; full CLI

## M6 — Hardening and docs
- [ ] README/user docs, self-scan in CI, cross-platform evidence, v0.1.0 candidate (not released)
