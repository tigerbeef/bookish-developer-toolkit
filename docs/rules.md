# Rules

Bookish QA has **26 rules**, all implemented, registered in `bookish_qa.rules.RULES` and tested
individually (`tests/test_rule_catalogue.py`, which also fails if this page and the code disagree).
Rule IDs are stable and never reused. Three IDs from the original design catalogue (BQ109 to BQ111)
were folded into BQ108 and BQ102 (ADR-018), so they do not exist.

All rules are pure functions over the inventory; they never touch the filesystem. The only stage that
reads file contents is the duplicate-hashing stage for BQ005 and manifest verification (directories:
`hashing.py` through `safefs`; ZIPs: SHA-256 computed while the entry is streamed for CRC
verification). Default severities are listed below and can be re-graded in a configuration file.
Rules marked *opt-in* do nothing unless the policy is given on the command line or in the
configuration (`--require`, `--allow`, `--max-file-size`, `--manifest`).

## Quick reference

| ID | Default | Applies to | Opt-in | What it finds | Typical fix |
|---|---|---|---|---|---|
| BQ001 | warning | dir, zip | no | Empty file (0 bytes) | Add the content or remove the file |
| BQ002 | info | dir, zip | no | Empty directory | Remove it or add its content |
| BQ003 | error | dir, zip | `--require` | A required file is missing | Add the file or correct the pattern |
| BQ004 | warning | dir, zip | no | Sensitive file name (error) or junk file (warning) | Remove it from the release |
| BQ005 | warning | dir, zip | no | Files with identical SHA-256 content | Keep one copy |
| BQ006 | warning | dir, zip | `--allow` | File matches none of the allowed patterns | Remove it or widen the patterns |
| BQ007 | warning | dir, zip | `--max-file-size` | File larger than the limit | Shrink or split it |
| BQ008 | warning | dir, zip | no | Name or path that breaks on Windows or macOS, or is not normalised | Rename the file |
| BQ009 | warning | dir | no | Symbolic link, junction or special file (never followed) | Replace it with a real file |
| BQ010 | error | dir | no | Entry could not be inspected (permissions, vanished, changed, too deep) | Fix access, or scan a stable copy |
| BQ100 | error | zip | no | Unsafe entry path (absolute, `..`, drive, control characters; backslash alone is a warning) | Re-create the ZIP with relative `/` paths |
| BQ101 | error | zip | no | Compression ratio above the limit (possible decompression bomb) | Inspect the archive's origin |
| BQ102 | error | zip | no | Entry count, size, metadata or time limit exceeded | Raise the limit within its ceiling if legitimate |
| BQ103 | warning | zip | no | Encrypted entry (content not verified) | Provide an unencrypted archive |
| BQ104 | error | zip | no | CRC, size or compressed-data integrity failure | Re-create the ZIP |
| BQ105 | error | zip | no | Duplicate entry names (exact: error; case/Unicode variants: warning) | Remove the duplicates |
| BQ106 | error | zip | no | Symbolic link, device or other special entry | Replace it with a real file |
| BQ107 | warning | zip | no | Nested archive (never opened) | Scan the inner archive separately |
| BQ108 | error | zip | no | Invalid ZIP structure (unsupported method or feature: warning) | Re-create the ZIP |
| BQ200 | error | dir, zip | `--manifest` | Manifest missing or unreadable | Fix the path or permissions |
| BQ201 | error | dir, zip | `--manifest` | Manifest invalid (JSON, schema, types, hash, size) | Regenerate it |
| BQ202 | error | dir, zip | `--manifest` | Declared file is not present | Restore the file or update the manifest |
| BQ203 | warning | dir, zip | `--manifest` | File present but not declared | Declare it or remove it |
| BQ204 | error | dir, zip | `--manifest` | SHA-256 differs (same size) | The file changed: investigate |
| BQ205 | error | dir, zip | `--manifest` | Size differs (the file is not hashed) | The file changed: investigate |
| BQ206 | error | dir, zip | `--manifest` | Unsafe, duplicate or self-referencing manifest path | Fix the manifest entry |

Default gate: `--fail-on error` exits 1 for any error. `bookish-qa` also exits 1 for an incomplete
inspection when `--require-complete` is given.

## Files and directories (BQ001-BQ010)

### BQ001 — Empty file · warning
A regular file of exactly 0 bytes.
- Not reported for conventionally empty files: `.gitkeep`, `.keep`, `.nojekyll`, `__init__.py`, `py.typed` (the PEP 561 marker).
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
  the severity can be changed in the configuration file (`[rules.severity]`).

### BQ009 — Link or special file · warning
- Symbolic links, Windows junctions and other name-surrogate reparse points. **Never followed**;
  the link target is neither read nor reported.
- Special files (devices, sockets, FIFOs). Never opened.

### BQ010 — Entry could not be inspected · error
Per-entry failure, reported with a short, path-free reason. Examples: `permission denied`,
`disappeared during scan`, `changed during scan (no longer a regular file)`,
`changed during scan (size differs)`, `maximum directory depth exceeded; not inspected`.
A scan with BQ010 findings is incomplete; the default gate (`--fail-on error`) therefore fails it.

## ZIP archives (BQ100-BQ108)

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

## File policy, duplicates and portability (BQ003, BQ005-BQ008)

### BQ003 - Missing required file - error (opt-in: `--require GLOB`, repeatable)
Each pattern must match at least one *file* (a directory does not satisfy it). Scan-level finding.
Globs are matched against the whole scan-root-relative path, case-sensitively: `*`, `?`, `[..]` never
cross `/`; a `**` segment matches zero or more directories. `README.md` is the root file only;
`**/README.md` is one anywhere.

### BQ005 - Duplicate content - warning
Files with identical SHA-256. The first path in sort order is the original; every other path is
reported. Empty files are excluded (BQ001). Directories: only files sharing a size with another file
are hashed, always through `safefs.sha256_contained` (links are never followed), under a per-file
(1 GiB) and total (4 GiB) byte budget. ZIPs: the hash is taken from the verified stream, so an entry
with a bad CRC, wrong size or unsupported method is never hashed. Anything that could not be hashed
makes the scan INCOMPLETE ("duplicate detection is partial"); it is never silently skipped. A file whose size or
mtime changes while it is being read is also treated as unhashed (KL-045).
Hard links to one inode are reported as duplicates (KL-044).

### BQ006 - Unexpected file - warning (opt-in: `--allow GLOB`, repeatable)
If any allow pattern is given, every file must match one of them.

### BQ007 - File too large - warning (opt-in: `--max-file-size SIZE`)
Files strictly larger than SIZE bytes (suffix K/M/G = powers of 1024). ZIP entries use the declared size.

### BQ008 - Portability - warning (info for a long path alone)
One finding per entry listing every problem: reserved Windows device names (CON, PRN, AUX, NUL,
COM1-9, LPT1-9 incl. superscript digits, with or without extension); characters invalid on Windows
(`<>:"|?*`, control characters; backslash too in directory scans, where BQ100 does not apply);
trailing space or dot; invisible, bidirectional-control or unassigned characters; undecodable bytes;
component over 255 bytes; relative path over 260 characters; names not NFC-normalised; and, for
directories only, two entries that differ only by case or normalisation (archives use BQ105).
Not detected: homoglyphs / mixed-script confusables (needs Unicode script data; KL-026).

## Manifests (BQ200-BQ206)

Active only when a manifest is given (`--manifest FILE` or `[manifest] path`). Full schema and
behaviour: [manifest.md](manifest.md).

| Rule | Severity | Meaning |
|---|---|---|
| BQ200 | error | Manifest missing or unreadable (nothing verified; scan incomplete) |
| BQ201 | error | Manifest invalid: bad JSON, schema, types, hash or size (nothing verified; scan incomplete) |
| BQ202 | error | Declared file not present as a regular file |
| BQ203 | warning | File present but not declared (the manifest itself is exempt) |
| BQ204 | error | SHA-256 differs (same size) |
| BQ205 | error | Size differs (the file is not hashed) |
| BQ206 | error | Unsafe, duplicate or self-referencing declaration (those entries are excluded) |

Directory hashing for verification is selective: only declared files whose size matches are read,
through `safefs`, inside the hashing budget; a file that cannot be hashed leaves the scan INCOMPLETE.

## Configurable severities

`[rules.severity]` in the configuration file re-grades any rule (`error`, `warning`, `info`) or turns
it `off`. Protected rules (BQ010, BQ100, BQ101, BQ102, BQ104, BQ105, BQ106, BQ108, BQ201, BQ206) cannot
be turned off. Disabled rules are listed in the report. See [configuration.md](configuration.md).

See [architecture.md](architecture.md) and [threat-model.md](threat-model.md).
