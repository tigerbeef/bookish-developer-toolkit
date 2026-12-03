# Bookish QA report

- **Result:** FAIL (fail-on `warning`, require-complete)
- **Target:** `product` (directory)
- **Tool:** bookish-qa {{VERSION}}, report schema bookish-qa-report v1
- **Inspection:** **INCOMPLETE** - not everything could be verified
  - `2 files could not be hashed, so hash-based checks are partial`

## Summary

| Errors | Warnings | Info | Total |
|---:|---:|---:|---:|
| 3 | 1 | 1 | 5 |

Inspected: 2 files, 1 directory, 1 link, 0 other.

Manifest: loaded (1 file declared).

Rules disabled by configuration: BQ005, BQ008

## Findings

### Error (3)

- **BQ004** `x/.env\x1b[31m\x0a# Injected\u202e`
  - `Sensitive file name '.env\x1b[31m' (contents were not read).\x0a# Injected`
  - Hint: `Remove it from the release.`
- **BQ201** (scan)
  - `Scan-level problem.`
- **BQ204** `a.txt`
  - `SHA-256 differs from the manifest.`

### Warning (1)

- **BQ001** ``b|c`d.txt``
  - `Empty file (0 bytes).`
  - Hint: `Add content.`

### Info (1)

- **BQ002** `docs`
  - `Empty directory.`
  - Hint: `Remove it.`
