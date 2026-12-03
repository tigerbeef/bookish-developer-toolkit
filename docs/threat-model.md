# Threat model and safety requirements

Inputs (folders, ZIPs, manifests, config) are untrusted. Requirements below are normative and each maps to tests (see `docs/dev/qa-evidence/`). Status after M1: **section 3 (input traversal) is implemented for directory scans** and tested; section 2 (output) was design only until M4, which implements it (see section 2). Status after M2: **section 1 (archive limits) is implemented for ZIP scanning** (R-01 to R-09; the R-09 wall-clock budget is cooperative, see KL-032; content reads use `safefs`, see KL-015/KL-039) and tested with synthetic hostile fixtures.

## 1. Archive resource limits

| ID | Requirement | Default (configurable downward; hard ceiling noted) |
|---|---|---|
| R-01 | **Pre-flight before `zipfile` opens the archive.** Read the End-of-Central-Directory record (including ZIP64) ourselves and reject on declared entry count, central-directory size or comment length over limits. Python's `zipfile` loads the whole central directory into memory on open, so limits must be checked first. | entries 10,000 (ceiling 100,000); central directory 16 MiB |
| R-02 | **Streamed decompression limits.** Declared sizes in headers can lie. Count bytes actually produced while streaming and abort the entry when exceeded. | per entry 1 GiB; per archive 2 GiB |
| R-03 | **Compression-ratio limit**, applied on real streamed bytes after a minimum size threshold to avoid false positives on tiny files. | 100:1 per entry (threshold 1 MiB); aggregate ratio checked too |
| R-04 | **Bounded memory.** Fixed-size chunked reads (64 KiB). Never call `read()` on a whole entry. Only STORED and DEFLATE are decompressed; BZIP2/LZMA/others are reported (BQ108, warning) and not decompressed because of their memory behaviour. | peak memory independent of entry size |
| R-05 | **Metadata limits.** Entry-name length, extra-field length and archive comment length; reject NUL/control characters; decode names per the UTF-8 flag else CP437; report ambiguity. | name 1,024 bytes; extra 64 KiB |
| R-06 | **Overlapping / quine-style entries.** Detect local-header ranges that overlap in the central directory (BQ108) so a small file cannot expand into a large virtual one. | always on |
| R-07 | **Never extract.** No `extract*`, no writing archive contents anywhere. | always |
| R-08 | **Unsafe paths.** Reject absolute paths, drive letters, `..` segments, backslash tricks and symlink entries (BQ100/BQ106). | always on |
| R-09 | **Wall-clock budget** for a scan to bound CPU abuse. | 60 s default; `None` disables; cooperative |

## 2. Output safety (all writes are explicit and opt-in)

**Status (M5): implemented in `bookish_qa/safeout.py`, the only module that creates files. `scan` writes
only when `--output FILE` is given (the report), and `manifest generate --output FILE` writes the
manifest; both go through the same writer and rules.** Refusals exit with code 3 and leave
nothing behind. Platform notes: the Windows path is exercised by the local suite and by CI; the POSIX
path (descriptor-relative, `O_NOFOLLOW`) runs in CI only, and its tests are skipped on Windows (KL-054).

| ID | Requirement | M4 status |
|---|---|---|
| O-01 | `scan` writes nothing unless `--output FILE` is passed. The only writes are `manifest generate --output` and `scan --output` (the report), and the destination is always explicit. | Implemented; an invariant test fails if any module other than `safeout` creates files or any module other than the CLI imports it. |
| O-02 | **No overwrite.** Existing output paths are refused. | Implemented, **stricter than designed: there is no `--force`**. The pre-check, the exclusive temp file and the non-replacing publish (`os.link` on POSIX, `os.rename` on Windows) all refuse an existing target, so a creation race cannot replace a file either. |
| O-03 | **Never write over a source.** | Implemented (the output may not equal, or be inside, the source; compared after resolving case and short names). |
| O-04 | **Never write inside the scan target.** | Implemented: refused with "the output location is inside the scanned directory". For a ZIP source the output may not be the archive itself. |
| O-05 | **No symlink traversal on output.** The parent must already exist; no implicit `mkdir -p`. | Implemented. POSIX: each component is opened with `O_NOFOLLOW` relative to the previous descriptor. Windows: the parent directory is opened as a pinned handle (no delete sharing, so it cannot be renamed or replaced while in use) and its final path must equal the requested one, which refuses junctions and symlinked parents. A symlinked parent (for example macOS `/tmp`) is refused; use the real path (KL-055). |
| O-06 | **Atomic, exclusive creation.** | Implemented: a temporary file created `O_EXCL` in the destination directory (relative to the parent descriptor on POSIX), written, flushed and fsynced, then published without replacing. On any error the temporary file is removed, so no partial manifest remains. Filesystems without hard links are refused on POSIX rather than falling back to a replacing rename (KL-056). |
| O-07 | **Manifest self-reference.** | Implemented differently from the design: only an *external* manifest is supported, so generation never includes its own output (it is refused inside the source). When verifying a manifest located inside the scanned directory, it is exempt from BQ203 and a declaration of it is BQ206. |
| O-08 | **Output name validity** (new). | Implemented: the raw name is checked before normalisation; Windows-invalid characters, reserved device names, trailing dot or space, control characters and over-long names are refused. |

## 2a. Configuration and manifest inputs (new in M4)

| ID | Requirement | Status |
|---|---|---|
| C-01 | The configuration file is untrusted: explicit `--config` only (never discovered), read through `safefs` (no links), at most 64 KiB, strict UTF-8, closed schema (unknown tables and keys rejected), exact types. | Implemented |
| C-02 | Every limit has a hard ceiling applied at the CLI/TOML boundary (`config.validate`). Limits cannot be disabled; time budgets cannot be removed. | Implemented (library callers may use smaller test limits; ceilings are not enforced for them, KL-057) |
| C-03 | Glob patterns are bounded in count, length, segments, `**` use and wildcards per segment (KL-049). | Implemented |
| C-04 | Safety rules cannot be set to `off`; disabled rules are always listed in the report. | Implemented |
| M-01 | The manifest is untrusted: read through `safefs`, at most 16 MiB and 1,000,000 entries, strict UTF-8, duplicate keys, `NaN`/`Infinity`, unknown keys and wrong types rejected, with the same validation for directory and ZIP inputs. | Implemented |
| M-02 | Manifest paths are validated as relative, `/`-separated, traversal-free names; duplicates and self-references are rejected (BQ206). Nothing in a manifest is ever opened by path: entries are only compared with the inventory. | Implemented |
| M-03 | The total hashing budget is never exceeded: each read is limited to the listed size, so total bytes read are at most `hash_total_bytes` (KL-050). A file that grows or changes during hashing is reported unhashed. | Implemented |
| M-04 | An inspection that could not verify the manifest (missing, invalid, unreadable) or could not hash a file is reported INCOMPLETE, never as a clean pass. | Implemented |

## 2b. Reports (new in M5)

| ID | Threat | Mitigation |
|---|---|---|
| RP-01 | Terminal injection through file names or messages (escape sequences, OSC titles, bidirectional overrides) | Text: every dynamic string passes `sanitize()`. JSON: pure ASCII, every control and non-ASCII character is a `\uXXXX` escape. Markdown: sanitized, then placed in a code span. Tested with hostile names in all formats. |
| RP-02 | Markdown/HTML/link injection into issues, PRs or wikis (fake headings, links, images, autolinks, raw HTML, table-cell breaks) | Untrusted text appears only inside code spans with a fence longer than any backtick run; tables contain only tool-produced numbers. Property test against an independent CommonMark code-span reader plus fixed hostile cases. |
| RP-03 | Disclosure of local paths, usernames, configuration or manifest locations, or file contents | Reports contain only scan-root-relative paths, the target base name and tool text; tests scan a temporary directory and assert that its absolute path, the manifest and configuration locations and file contents never appear in any format. Residual: a hostile file name can itself contain text such as a username (KL-063). |
| RP-04 | Report output overwriting or planting files | `scan --output` uses `safeout` (no overwrite, never inside the scanned directory or over the scanned archive, no symlinked parents, atomic publish). |
| RP-05 | Non-reproducible or ambiguous reports | Deterministic ordering, sorted keys, no timestamps; completeness and the gate result are explicit fields; tests check the JSON verdict against the process exit code. |
| RP-06 | A consumer trusting report strings | Documented: report strings are untrusted data ([reports.md](reports.md)). |

## 3. Input traversal safety

- Directory scans use `lstat`/`scandir(follow_symlinks=False)`; symlinks, junctions and Windows
  reparse points are **reported (BQ009), never followed**. A symlinked scan root is resolved once
  and recorded.
- Files are opened `rb`; `O_NOFOLLOW` is used where available; after opening, `fstat` must show a
  regular file. Size growth during hashing is detected and reported (TOCTOU mitigation).
- Reports never contain absolute paths; the target appears by basename.
- No network code. A test fails if `socket`, `ssl`, `urllib.request` or `http.client` are imported
  by the package.

## 4. Out of scope (documented limitations)

Malware detection, secrets detection, and format-level validation (EPUB/PDF) are complements, not
goals of Phase 1. See [KNOWN_LIMITATIONS](dev/KNOWN_LIMITATIONS.md).
