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

## Implemented (M2, ZIP archives)

Archives are inspected **without extraction**; see [threat-model.md](threat-model.md) section 1.
Directory-only rules (BQ009, BQ010) do not run on archives; BQ001, BQ002 and BQ004 do.
Archive-level problems (no entry path) are shown as `(scan)`.

### BQ100 - Unsafe entry path - error (warning for backslashes only)
Absolute paths, drive letters, `..` segments, control/NUL characters, empty names, invalid UTF-8
in a name flagged as UTF-8 (all errors); backslash separators alone are a warning.
Names are decoded as UTF-8 when flagged, otherwise CP437.

### BQ101 - Compression ratio - error
Per entry, measured on **bytes actually streamed** (not the header), only above a minimum size;
reading stops as soon as the ratio is exceeded. Also an aggregate archive-level ratio.

### BQ102 - Size or count limit - error
Entry count, central-directory size, comment length, name/extra-field length (all checked before
anything large is read), declared entry size over the limit, and total streamed bytes over the
archive budget (remaining entries are then not inspected, and the report says so).

### BQ103 - Encrypted entry - warning
Traditional/strong/AES encryption. The entry is not decompressed; its content is unverified.

### BQ104 - Integrity failure - error
CRC-32 mismatch, streamed size differing from the declared size (reading stops once the stream
exceeds the declared size), corrupt or truncated deflate data.

### BQ105 - Duplicate names - error / warning
Exact duplicates are errors. Names that differ only by case or Unicode normalisation (they collide
on case-insensitive filesystems) are warnings. A file and a directory with the same name collide.

### BQ106 - Special entry - error
Symbolic links, devices, FIFOs and sockets (from Unix attributes). Link targets are never read.

### BQ107 - Nested archive - warning
Detected by extension (`.zip .jar .war .apk .7z .rar .tar .gz .tgz .bz2 .xz .zst`) and by magic
bytes at the start of the streamed content. Nested archives are **never opened or recursed into**.

### BQ108 - Invalid ZIP structure - error (warning for unsupported methods)
Missing/duplicated end-of-central-directory data, inconsistent central-directory location, wrong
entry count, malformed ZIP64 records or extra fields, split archives, damaged or mismatching local
headers (name or compression method), data extending past the data area, overlapping entries
(possible overlapping-entry bombs), trailing data. Compression methods other than STORED and
DEFLATE are reported and not decompressed (warning). Entries that set the patched-data flag or need a
ZIP version above 6.3 are reported as unsupported and not verified (warning).

### Complete vs incomplete inspection
The text report always states `Inspection: complete` or `Inspection: INCOMPLETE` with reasons (encrypted,
unsupported method/feature, damaged structure, size/count/ratio/time limits, entries not streamed, special
entries, nested archives not opened). An incomplete scan is never a full validation. `--require-complete`
exits 1 on an incomplete scan even when no finding reaches `--fail-on`. The archive time budget (default
60 s) reports as BQ102 and makes the scan incomplete.

BQ109-BQ111 from the original catalogue are **folded into BQ108/BQ102 in M2** (unsupported method,
overlap, oversized metadata). A file that does not look like a ZIP at all is not a finding: it is
an input error (exit code 3).

## Planned (not implemented)

| Group | IDs | Milestone |
|---|---|---|
| Files | BQ003 missing required file - BQ005 SHA-256 duplicates - BQ006 unexpected file - BQ007 size limits - BQ008 portability | M3 |
| Manifest | BQ200-BQ206 | M4 |

See [architecture.md](architecture.md) and [threat-model.md](threat-model.md).
