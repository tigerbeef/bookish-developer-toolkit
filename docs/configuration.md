# Configuration (TOML, schema version 1)

Configuration is optional and **explicit**: it is used only when you pass `--config FILE`. A
`bookish-qa.toml` found inside a scanned product is never read, so a product cannot change how it is
judged. The file is untrusted input: it must be an existing regular file (links are refused), at
most 64 KiB, strict UTF-8, valid TOML, and it is checked against a closed schema. Unknown tables or
keys, wrong types, out-of-range values and duplicate keys are all errors (exit code 2).

The report format and output file (`--format`, `--output`) are command-line only and cannot be set in a
configuration file, so a shared configuration cannot redirect where reports are written.

Precedence: built-in defaults, then the file, then command-line options (`--require`, `--allow`,
`--max-file-size`, `--manifest`, `--fail-on`, `--require-complete/--no-require-complete`). A
command-line list replaces the file's list; it does not extend it.

```toml
schema_version = 1          # required; this release supports 1

[scan]
max_entries = 1000000       # 1 .. 10,000,000   directory entries before the scan stops
max_depth = 256             # 1 .. 1,024
fail_on = "error"           # error | warning | info | never   (exit 1 at/above this severity)
require_complete = false    # true: exit 1 if the inspection was incomplete

[files]
required = ["README.md", "**/LICENSE*"]   # BQ003: each must match at least one file
allowed = ["*.md", "docs/**"]             # BQ006: if set, every file must match one
max_file_size = "20M"                     # BQ007: bytes, or a string with K/M/G (powers of 1024)

[hashing]                   # duplicate detection (BQ005), manifest verification and generation
max_file_bytes = "1G"       # 1 .. 16 GiB   per file
max_total_bytes = "4G"      # 1 .. 64 GiB   total bytes read per scan; never exceeded

[archive]                   # ZIP limits; each may be lowered freely, raised only to its ceiling
max_entries = 10000                     # 1 .. 100,000
max_central_directory_bytes = "16M"     # 1 KiB .. 64 MiB
max_comment_bytes = 4096                # 0 .. 65,535
max_name_bytes = 1024                   # 16 .. 4,096
max_extra_bytes = 65536                 # 0 .. 1 MiB
max_entry_bytes = "1G"                  # 1 .. 16 GiB   counted on real decompressed output
max_total_bytes = "2G"                  # 1 .. 64 GiB
max_ratio = 100                         # 1 .. 10,000   uncompressed : compressed
ratio_min_bytes = "1M"                  # 1 .. 1 GiB    ratio is not applied below this size
max_seconds = 60                        # 1 .. 3,600    wall-clock budget per archive

[rules.severity]            # BQ### = "error" | "warning" | "info" | "off"
BQ005 = "error"
BQ008 = "off"

[manifest]
path = "release/manifest.json"   # same as --manifest; relative to this file's directory
```

## Safety bounds

* **Ceilings, not defaults.** Limits can be tightened freely and raised only up to the ceilings
  above. There is no way to disable a limit: `0`, negative values, `null`/absent time budgets and
  booleans in place of numbers are rejected. The ceilings apply identically to values given on the
  command line. (Library callers constructing `ScanConfig` directly may use smaller test values; the
  ceilings are enforced at the configuration boundary, `config.validate`.)
* **Glob patterns are bounded** (KL-049): at most 128 patterns per list, 256 characters, 16 `/`
  segments, 4 `**` segments, 8 wildcards (`* ? [`) per segment and 512 segments in total. Matching
  is a dynamic program, O(pattern segments x path segments), and these bounds cap the work per path.
* **Safety rules cannot be silenced.** `BQ010`, `BQ100`, `BQ101`, `BQ102`, `BQ104`, `BQ105`,
  `BQ106`, `BQ108`, `BQ201` and `BQ206` can be re-graded (for example to `warning`) but not set to
  `off`. Any rule that *is* turned off is listed in every report ("Rules disabled by configuration")
  so a clean report can never hide that a check was off.
* A severity override applies to every finding of that rule (including `BQ004`, which has two
  built-in severities).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No findings at or above `fail_on`, and (with `require_complete`) the inspection was complete |
| 1 | Findings at or above `fail_on`, or an incomplete inspection with `require_complete` |
| 2 | Usage error or **invalid configuration** |
| 3 | Unreadable input, refused or failed output (`manifest generate`), generation refused, or internal error |

An **incomplete** inspection (something could not be verified: encrypted entry, unhashable file,
unreadable or invalid manifest, over-limit content, ...) is always labelled `INCOMPLETE` in the
report and is never shown as a clean pass; it only changes the exit code with `require_complete`.
