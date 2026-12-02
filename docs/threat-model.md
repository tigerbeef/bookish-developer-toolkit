# Threat model and safety requirements

Inputs (folders, ZIPs, manifests, config) are untrusted. Requirements below are normative for
M1–M6 and each will map to tests (see `docs/dev/MILESTONES.md`). Status after M1: **section 3 (input traversal) is implemented for directory scans** and tested; section 2 (output) is **design only**. Status after M2: **section 1 (archive limits) is implemented for ZIP scanning** (R-01 to R-09; the R-09 wall-clock budget is cooperative, see KL-032; content reads use `safefs`, see KL-015/KL-039) and tested with synthetic hostile fixtures.

## 1. Archive resource limits

| ID | Requirement | Default (configurable downward; hard ceiling noted) |
|---|---|---|
| R-01 | **Pre-flight before `zipfile` opens the archive.** Read the End-of-Central-Directory record (including ZIP64) ourselves and reject on declared entry count, central-directory size or comment length over limits. Python's `zipfile` loads the whole central directory into memory on open, so limits must be checked first. | entries 10,000 (ceiling 100,000); central directory 16 MiB |
| R-02 | **Streamed decompression limits.** Declared sizes in headers can lie. Count bytes actually produced while streaming and abort the entry when exceeded. | per entry 1 GiB; per archive 2 GiB |
| R-03 | **Compression-ratio limit**, applied on real streamed bytes after a minimum size threshold to avoid false positives on tiny files. | 100:1 per entry (threshold 1 MiB); aggregate ratio checked too |
| R-04 | **Bounded memory.** Fixed-size chunked reads (64 KiB). Never call `read()` on a whole entry. Only STORED and DEFLATE are decompressed; BZIP2/LZMA/others are reported (BQ109) and not decompressed because of their memory behaviour. | peak memory independent of entry size |
| R-05 | **Metadata limits.** Entry-name length, extra-field length and archive comment length; reject NUL/control characters; decode names per the UTF-8 flag else CP437; report ambiguity. | name 1,024 bytes; extra 64 KiB |
| R-06 | **Overlapping / quine-style entries.** Detect local-header ranges that overlap in the central directory (BQ110) so a small file cannot expand into a large virtual one. | always on |
| R-07 | **Never extract.** No `extract*`, no writing archive contents anywhere. | always |
| R-08 | **Unsafe paths.** Reject absolute paths, drive letters, `..` segments, backslash tricks and symlink entries (BQ100/BQ106). | always on |
| R-09 | **Wall-clock budget** for a scan to bound CPU abuse. | 60 s default; `None` disables; cooperative |

## 2. Output safety (all writes are explicit and opt-in)

| ID | Requirement |
|---|---|
| O-01 | `scan` writes nothing unless `--output` is given. Reports otherwise go to stdout. |
| O-02 | **No overwrite by default.** Existing output paths are refused. `--force` replaces only a regular file previously created as an output and never a scanned input. |
| O-03 | **Never write over a source.** Refuse if the output path equals, or resolves (`samefile`) to, the scan target, the scanned archive, the manifest being verified, or any file in the inventory. |
| O-04 | **Never write inside the scan target.** Refuse output paths located within a scanned directory (prevents contaminating the product and self-inclusion). |
| O-05 | **No symlink traversal on output.** Refuse if the output path or any parent component is a symlink, junction or other reparse point. The parent directory must already exist; no implicit `mkdir -p`. |
| O-06 | **Atomic, exclusive creation.** Write to a temporary file in the destination directory opened with exclusive-create semantics, then rename into place. Refuse non-regular targets (devices, FIFOs). |
| O-07 | **Manifest self-reference.** `manifest generate` excludes its own output file from the inventory and never lists itself. When verifying, the manifest file is exempt from the "undeclared file" check, and a manifest entry that names the manifest itself is reported as BQ206. |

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
