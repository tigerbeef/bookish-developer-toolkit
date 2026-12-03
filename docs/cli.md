# Command-line reference

```
bookish-qa [--version] [-h] COMMAND ...
```

Nothing is sent over the network, nothing is extracted, and the only files ever created are the single
new file you name with `--output`.

## `scan PATH`

Scan a directory or a ZIP archive without modifying it. Links are never followed and archives are
never extracted.

| Option | Meaning |
|---|---|
| `--config FILE` | TOML configuration; never discovered automatically. Command-line options override it ([configuration.md](configuration.md)) |
| `--manifest FILE` | Verify the product against a manifest (BQ200-BQ206; [manifest.md](manifest.md)) |
| `--fail-on {error,warning,info,never}` | Exit 1 if any finding has at least this severity (default `error`) |
| `--require-complete` / `--no-require-complete` | Also exit 1 if the inspection was incomplete |
| `--require GLOB` | BQ003: a file matching the glob must exist (repeatable) |
| `--allow GLOB` | BQ006: every file must match one of these globs (repeatable) |
| `--max-file-size SIZE` | BQ007: flag larger files (bytes; suffix K, M or G) |
| `--format {text,json,markdown}` | Report format (default `text`; [reports.md](reports.md)) |
| `--output FILE` | Write the report to this new file instead of standard output; never overwrites. `-` is **not** standard output: it names a file called `-` (omit `--output` and redirect instead) |

## `manifest generate SOURCE --output FILE`

Hash every file of a directory or ZIP and write a deterministic manifest to a new file. Refuses if
the source cannot be fully hashed, if the output exists, or if it is inside the source
([manifest.md](manifest.md)). `--config FILE` supplies limits only.

## `schema`

Print the JSON Schema of the JSON report (version 1) to standard output.

## Exit codes (stable contract)

| Code | Meaning |
|---|---|
| 0 | No finding at or above `--fail-on` (and, with `--require-complete`, the inspection was complete) |
| 1 | Findings at or above `--fail-on`, or an incomplete inspection with `--require-complete` |
| 2 | Usage error or invalid configuration |
| 3 | Unreadable input, refused output path, closed output pipe, or internal error |
| 130 | Interrupted with Ctrl-C (prints `bookish-qa: interrupted`, no traceback) |

The exit code does not depend on `--format` or `--output`. An incomplete inspection that passes the
gate is still labelled incomplete in every format.

## Examples

```powershell
bookish-qa scan .\product
bookish-qa scan .\product --fail-on warning --require-complete
bookish-qa scan .\bundle.zip --format json --output report.json
bookish-qa scan .\product --manifest manifest.json --format markdown --output report.md
bookish-qa manifest generate .\product --output manifest.json
bookish-qa schema
```

In a CI job, for example, `bookish-qa scan . --format json --output report.json --require-complete`
fails the job (exit 1) on findings or an incomplete inspection and leaves a machine-readable report.
