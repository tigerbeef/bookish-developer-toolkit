# Rules

Status legend: **Implemented** = registered in `bookish_qa.rules.RULES`, tested, runs on every
scan. **Planned** = documented design only; no code exists.

All rules are pure functions over the inventory. They never read file contents. Severity is fixed
in M1; configurable severities arrive with TOML config in M4.

## Implemented (M1, directory scans)

### BQ001 — Empty file · warning
A regular file of exactly 0 bytes.
- Not reported for conventionally empty files: `.gitkeep`, `.keep`, `.nojekyll`, `__init__.py`.
- Not reported for entries that could not be inspected (those get BQ010).

### BQ002 — Empty directory · info
A directory with no entries inside it. A directory containing only links, or only other empty
directories, is reported only at the deepest empty level. Directories that could not be read are
skipped (BQ010 covers them).

### BQ004 — Forbidden or sensitive file · warning / error
Matched on the entry's own name, case-insensitively. Only the outermost forbidden directory is
reported (for example `.git` once, not every file inside).
- **error (sensitive name):** `.env`, `.env.*`, `*.pem`, `*.p12`, `*.pfx`, `id_rsa`, `id_dsa`,
  `id_ecdsa`, `id_ed25519`, `credentials.json`, `.npmrc`, `.pypirc`, `.netrc`.
  Names ending `.example`, `.sample`, `.template` or `.dist` (e.g. `.env.example`) are exempt.
  The scanner never opens these files for reading; the message says contents were not read.
- **warning (junk):** `.DS_Store`, `Thumbs.db`, `desktop.ini`, `__MACOSX`, `.git`, `.svn`, `.hg`,
  `__pycache__`, `*.pyc`, `*.pyo`, `*.swp`, `*.swo`, `*~`, `.idea`, `.vscode`.
- These are heuristics. False positives are possible (for example a public `.pem` certificate);
  user-configurable patterns arrive in M4.

### BQ009 — Link or special file · warning
- Symbolic links, Windows junctions and other name-surrogate reparse points. **Never followed**;
  the link target is neither read nor reported.
- Special files (devices, sockets, FIFOs). Never opened.

### BQ010 — Entry could not be inspected · error
Per-entry failure, reported with a short, path-free reason. Examples: `permission denied`,
`disappeared during scan`, `changed during scan (no longer a regular file)`,
`changed during scan (size differs)`, `maximum directory depth exceeded; not inspected`.
A scan with BQ010 findings is incomplete; the default gate (`--fail-on error`) therefore fails it.

## Planned (not implemented)

| Group | IDs | Milestone |
|---|---|---|
| Files | BQ003 missing required file · BQ005 SHA-256 duplicates · BQ006 unexpected file · BQ007 size limits · BQ008 portability | M3 |
| Archive | BQ100–BQ111 | M2 |
| Manifest | BQ200–BQ206 | M4 |

See [architecture.md](architecture.md) and [threat-model.md](threat-model.md).
