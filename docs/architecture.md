# Architecture

Status: **Phase 1 is implemented** (version 0.1.0): directory and ZIP scanning, 26 rules, strict
configuration, manifests, and text, JSON and Markdown reports. Sections below were written milestone by
milestone and describe what exists. See [rules.md](rules.md) for the rules, [cli.md](cli.md) for the
command line and [threat-model.md](threat-model.md) for the safety requirements.

## Pipeline

```
CLI (argparse) → Config → Scanner
                          ├─ Source: DirSource | ZipSource   (read-only, streaming)
                          ├─ Inventory: list[Entry]          (path, size, kind, lazy hashes)
                          ├─ Rules: pure functions (Inventory, Config) → Findings
                          └─ Report model → renderers: text | json | markdown
```

- Rules never touch the filesystem; they operate on the inventory, so folder and ZIP scans
  behave identically.
- Python 3.11+, standard library only (ADR-001).

## M4 additions

```
CLI → config_file (TOML, closed schema) → config.validate (ceilings) → ScanConfig
scan:      Scanner → inventory → hashing (safefs, exact reads, budget) → manifest.load/parse
           → rules (pure; severity overrides, "off") → completeness → report
manifest generate: Scanner(all_files) → manifest_gen.build_manifest (refuses on any gap)
           → safeout.write_new_file (the only writer; exclusive, atomic, never overwrites)
```

Exit codes are unchanged and backward compatible; code 2 now also covers invalid configuration and
code 3 also covers refused or failed manifest output. Details: [configuration.md](configuration.md),
[manifest.md](manifest.md).

## M5 additions: reports

```
ScanResult --> reporting.data.build_report (one dict: sorted findings, counts, completeness, verdict)
                 |-- json_report.render_json   (sorted keys, ASCII, deterministic)
                 |-- markdown.render_markdown  (untrusted strings only as inert code spans)
ScanResult --> reporting.text.render_text      (unchanged terminal report)
cli: --format selects the renderer; --output FILE -> safeout.write_new_file (only writer)
```

The JSON and Markdown reports are rendered from the same dictionary, so they cannot disagree. The
gate (`is_failure`/`exit_code`) has a single definition used by the CLI and all renderers. The JSON
schema ships inside the package (`reporting/report-v1.schema.json`, printed by `bookish-qa schema`).
Details: [reports.md](reports.md), [cli.md](cli.md).

## Exit codes (stable contract)

| Code | Meaning |
|---|---|
| 0 | Scan completed; no findings at or above `--fail-on` (an incomplete inspection is labelled but still 0 unless `--require-complete`) |
| 1 | Findings at or above `--fail-on`, or incomplete with `--require-complete` |
| 2 | Usage error or invalid configuration |
| 3 | Unreadable input, refused unsafe output path, generation refused, or internal error |

## Rule catalogue

| Group | IDs |
|---|---|
| Files (BQ003/BQ006/BQ007 are opt-in) | BQ001 empty file · BQ002 empty dir · BQ003 missing required · BQ004 forbidden junk · BQ005 SHA-256 duplicates · BQ006 unexpected file · BQ007 size limits · BQ008 portability · BQ009 symlink/reparse point/special file · BQ010 entry could not be inspected |
| Archive | BQ100 unsafe path · BQ101 ratio · BQ102 count/size limits · BQ103 encrypted · BQ104 corrupt CRC · BQ105 duplicate names · BQ106 special entry · BQ107 nested archive · BQ108 invalid ZIP (including unsupported compression, overlapping entries and oversized metadata; the design IDs BQ109-BQ111 were folded into BQ108/BQ102, ADR-018) |
| Manifest | BQ200 missing · BQ201 invalid · BQ202 declared file missing · BQ203 undeclared · BQ204 hash mismatch · BQ205 size mismatch · BQ206 unsafe/duplicate/self-referencing path |

Every rule has a stable ID and configurable severity (`error`, `warning`, `info`).

## Resource limits and output safety

Normative requirements live in [threat-model.md](threat-model.md). Both are defaults that users
may tighten; ceilings may not be disabled silently.

## Reports

Versioned JSON schema (`schema_version`), Markdown, and text. Deterministic ordering; paths are
relative to the scan root; the target is reported by basename only.
