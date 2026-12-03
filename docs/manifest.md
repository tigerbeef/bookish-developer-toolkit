# Manifests (schema version 1)

A manifest lists the regular files a product should contain, with each file's size and SHA-256. It
lets you detect that a delivered folder or ZIP differs from what was released.

```json
{
  "files": [
    {"path": "docs/guide.pdf", "sha256": "<64 lowercase hex>", "size": 123456}
  ],
  "hash_algorithm": "sha256",
  "schema": "bookish-qa-manifest",
  "schema_version": 1
}
```

All four top-level keys are required; entries have exactly `path`, `size`, `sha256`. Unknown keys
at either level are errors.

## Validation (BQ201, BQ206)

The manifest is untrusted input. It is read through `safefs` (a regular file, never a link), limited
to 16 MiB and 1,000,000 entries, decoded as strict UTF-8 (a BOM is invalid), and parsed with
**duplicate keys, `NaN`/`Infinity` and over-deep nesting (more than 8 levels, checked before parsing) rejected**.

| Check | Result |
|---|---|
| Not JSON, wrong/missing/unknown key, wrong type, unsupported version, size not an integer in `0..2^63-1`, `sha256` not 64 lowercase hex characters | **BQ201**: the manifest is invalid; nothing is verified and the scan is marked incomplete |
| Unsafe path (empty, absolute, `..` or `.` component, empty component or trailing `/`, backslash, drive letter, control characters, lone surrogate, over 4,096 characters or a 255-byte component) | **BQ206**: that declaration is excluded |
| Duplicate path (declared more than once) | **BQ206** once per path; all copies are excluded (an ambiguous declaration is not trusted) |
| An entry naming the manifest itself (when the manifest is inside the scanned directory) | **BQ206** |

Paths are `/`-separated, scan-root-relative and compared exactly (case-sensitive, no Unicode
normalisation): `README.md` and `Readme.md` are different files.

## Verifying (`scan --manifest FILE`)

```text
bookish-qa scan PRODUCT --manifest manifest.json
```

The manifest is a separate file given on the command line (or `[manifest] path` in the
configuration); it may live inside the scanned directory, in which case it is exempt from BQ203. The
same rules apply to directories and ZIP archives. ZIP hashes come from the CRC-verified stream; an
entry whose CRC, size or method could not be verified is never compared (the scan is incomplete
instead).

| Rule | Severity | Meaning |
|---|---|---|
| BQ200 | error | the manifest could not be read (missing, not a regular file, link, unreadable); nothing was verified |
| BQ201 | error | the manifest is invalid (see above) |
| BQ202 | error | declared, but not present as a regular file (a directory or link in its place counts as missing) |
| BQ203 | warning | present, but not declared |
| BQ204 | error | declared size matches but the SHA-256 differs |
| BQ205 | error | the size differs (reported instead of BQ204; the file is not read) |
| BQ206 | error | unsafe, duplicate or self-referencing declaration |

## Generating (`manifest generate`)

```text
bookish-qa manifest generate PRODUCT --output manifest.json [--config bookish-qa.toml]
```

* Output is **deterministic**: entries sorted by path (UTF-8 bytes), sorted keys, two-space indent,
  ASCII-only (`\uXXXX` escapes), LF newlines, no timestamps, no host or absolute-path data. The same
  content produces the same bytes on every platform, whether it comes from a directory or a ZIP.
* It **refuses** to write a manifest it cannot stand behind (exit 3, nothing written): any entry that
  could not be inspected, a symbolic link/junction/special file, an unsafe or duplicate path, a file
  that could not be hashed (over `[hashing]` limits, changed while being read, containment refused),
  or a damaged, encrypted or over-limit archive entry.
* `--output` is required and explicit. The write is exclusive and atomic and **never overwrites**
  (there is no `--force`); see [threat-model.md](threat-model.md) section 2. `scan` never writes.
