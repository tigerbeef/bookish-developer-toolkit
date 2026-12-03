# Troubleshooting

Start with the exit code, then the message (printed on standard error, prefixed `bookish-qa:`).

| Exit code | Meaning | Where to look |
|---|---|---|
| 0 | Passed the gate | Read the report anyway: warnings and INCOMPLETE notes may still matter |
| 1 | Findings at or above `--fail-on`, or INCOMPLETE with `--require-complete` | The findings list and the "Inspection" line |
| 2 | Usage error or invalid configuration | The message names the option or the configuration key |
| 3 | Input unreadable, output refused, or internal error | The message; see the table below |
| 130 | Interrupted with Ctrl-C | Not a failure of the tool |

## Messages and what to do

| Message | Meaning and fix |
|---|---|
| `cannot access scan path: does not exist` | The path is wrong. Check spelling and quoting (paths with spaces need quotes). |
| `scan path is not a ZIP archive` | A *file* was given that is not a ZIP. Only directories and ZIP files can be scanned. Other archive types (`.tar.gz`, `.7z`, `.rar`) are not supported (you can scan the folder they were made from). |
| `refused: the output path already exists (nothing is overwritten)` | `--output` never replaces a file. Choose a new name or delete the old report yourself. |
| `refused: the output location is inside the scanned directory` | A report written into the folder you are scanning would change the product. Write it somewhere else. |
| `refused: the output path is the scanned input` | `--output` names the ZIP (or folder) being scanned. |
| `refused: the output directory does not exist (it is never created)` | Create the folder first. |
| `refused: a parent directory is a link, junction or alias` / `... path is a link ...` | The output (or a file being read safely) is reached through a symbolic link, junction or Windows 8.3 short name. Use the real path. On macOS, `/tmp` is such a link (use `/private/tmp` or a folder in your home directory). |
| `refused: the output file name ...` | The name is empty, reserved, too long, contains control characters, or is not valid on Windows. |
| `refused: safe output is not supported on this platform` | The platform lacks the file-system features needed to write without risk of overwriting. Nothing was written. |
| `bookish-qa: error: output closed before the report was written` | The program reading the output (for example `\| head`) exited early. Not a defect. |
| `invalid configuration: ...` (exit 2) | The configuration file is rejected. The message names the key (`scan.fail_on: must be one of ...`). The file must be valid TOML, UTF-8, at most 64 KiB, with `schema_version = 1`; unknown keys are errors. See [configuration.md](configuration.md). |
| `invalid size: '1.5M' (use e.g. 500000, 20M, 2G)` | Sizes are whole numbers with an optional K, M or G suffix (powers of 1024). Use `1536K`. |
| `internal error (...)`; please report it | A bug. Re-run with the environment variable `BOOKISH_QA_DEBUG=1` to print a traceback and open an issue with the traceback and a **synthetic** reproduction (never attach private files). |

## "Inspection: INCOMPLETE"

The scan finished, but some content could not be verified. The report lists the reasons. Common ones:

| Reason | What it means | What you can do |
|---|---|---|
| encrypted entries | A password-protected ZIP entry cannot be read. | Provide an unencrypted archive, or accept that those entries are unverified. |
| entries with an unsupported compression method | Only STORED and DEFLATE are decompressed. | Re-create the ZIP with standard compression. |
| entries could not be inspected (see BQ010) | A file or folder could not be read (permissions, vanished, changed during the scan, too deep). | Fix permissions or scan a quiet copy. |
| files could not be hashed | A file was too large for the hashing budget, changed while being read, or could not be opened safely. Duplicate detection (BQ005) and manifest checks (BQ204) are then partial. | Raise `hashing.max_file_bytes` / `max_total_bytes` (up to their ceilings), or scan a stable copy. |
| a resource limit or the time budget stopped inspection (see BQ102) | The archive is bigger, deeper or slower than the limits. | If the archive is legitimate, raise the matching `[archive]` limit within its ceiling. |
| nested archives (content not scanned) / special entries | Archives inside archives are never opened. | Scan the inner archive separately. |
| the manifest could not be read / is invalid | Nothing was verified against it. | Fix the manifest (BQ200/BQ201). |

An incomplete scan that passes the gate exits 0 unless you use `--require-complete`.

## False positives and noisy results

- **BQ004 flags a file that is fine** (for example a public `.pem` certificate): the check is a name
  heuristic. Re-grade it (`[rules.severity] BQ004 = "info"`) or accept it. Names ending `.example`,
  `.sample`, `.template` or `.dist` (for example `.env.example`) are exempt. Protected rules cannot
  be switched off, but BQ004 can be.
- **BQ005 reports hard-linked or intentionally duplicated files:** this is expected; tune the
  severity or ignore it.
- **BQ008 reports names that only matter on Windows:** if you only ship to macOS and Linux, set
  `BQ008 = "info"` or `"off"`.
- **BQ002 empty directories** are `info` by default and do not fail a default scan.
- **Too many findings to read:** use `--format json` and filter by rule, or `--fail-on error` (the
  default) in CI and read the full report separately. There is no cap on the number of findings
  (limitation KL-062).

## A scan is slow

Duplicate detection hashes only files that share a size with another file. Very large trees mean many
entries to list; ZIPs are limited by the time budget (default 60 s). See
[the benchmarks in the M6 QA evidence](dev/qa-evidence/M6.md) for what to expect, and lower
`scan.max_entries` or scan a subfolder if needed.

## Windows specifics

- A path with spaces must be quoted: `bookish-qa scan "C:\My Products\planner"`.
- PowerShell treats `\` normally but `*` globs in `--require` / `--allow` must be quoted so that the
  shell does not expand them: `--require "LICENSE*"`.
- Junctions and symbolic links inside a scanned folder are reported (BQ009) and never followed.

## Still stuck?

Open an issue at https://github.com/tigerbeef/bookish-developer-toolkit/issues with: the command (with
private names removed), the exit code, the message, your Python version and operating system. For a
suspected vulnerability, do **not** open a public issue; follow [SECURITY.md](../SECURITY.md).
