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
