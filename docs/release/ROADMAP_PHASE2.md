# Proposed Phase 2 roadmap

**A proposal for discussion. Phase 2 has not begun and will not begin without the maintainer's
explicit authorization.** Order is by value and risk; each item would be its own reviewed milestone with
tests, evidence and a stop.

## Candidates

| # | Theme | Why | Notes |
|---|---|---|---|
| 1 | **Close Phase 1 gaps** | Make 0.1.x trustworthy | Verify CI for the `installed` job (KL-070); enable vulnerability reporting (KL-006); triage first user feedback; false-positive fixes |
| 2 | **More archive formats** | Creators ship `.tar.gz`, `.7z`, `.epub` (a ZIP) | Start with tar.gz using the same bounded, never-extract design; EPUB container structure checks as optional rules |
| 3 | **Format-aware checks (opt-in)** | Missing `mimetype` in EPUB, broken PDF headers | Keep read-only; strict limits; clearly labelled shallow checks, not validation |
| 4 | **SARIF output** | Lets findings appear in GitHub code scanning | A new report format, with its own schema and injection tests |
| 5 | **Rule configuration per path** | Large bundles need different policies per folder | Careful design; the config schema is closed today |
| 6 | **Baseline / suppress file** | Adopt on a messy product without noise | Must be explicit, reviewed and never hide protected rules |
| 7 | **Streaming reports** | KL-068 memory on pathological scans | Only if real usage shows the need |
| 8 | **Performance** | KL-025 | Parallel hashing with the same budgets; measure on Linux and macOS too |
| 9 | **Packaging** | Easier install | Trusted-publishing workflow, `pipx` guidance, optionally a standalone zipapp |
| 10 | **Plugin or custom-rule API** | Extensibility | Highest risk (executes third-party code); defer until there is demand and a safe design |

## Out of scope unless priorities change

Malware or secret scanning (use dedicated tools), network features, auto-fixing or modifying files,
and anything that uses proprietary Bookish Marketplace assets.

## Entry conditions for Phase 2

0.1.0 published and verified by the maintainer, CI green on `main`, vulnerability reporting enabled, and
at least some real feedback to prioritise from.
