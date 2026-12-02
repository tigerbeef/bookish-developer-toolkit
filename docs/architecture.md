# Architecture (Phase 1 design)

Status: design for M1–M6. M0 implements only the CLI skeleton and exit-code constants.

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

## Exit codes (stable contract)

| Code | Meaning |
|---|---|
| 0 | Scan completed; no findings at or above `--fail-on` |
| 1 | Findings at or above `--fail-on` |
| 2 | Usage error or invalid configuration |
| 3 | Unreadable input, refused unsafe output path, or internal error |

## Rule catalogue (planned)

| Group | IDs |
|---|---|
| Files | BQ001 empty file · BQ002 empty dir · BQ003 missing required · BQ004 forbidden junk · BQ005 SHA-256 duplicates · BQ006 unexpected file · BQ007 size limits · BQ008 portability · BQ009 symlink · BQ010 unreadable |
| Archive | BQ100 unsafe path · BQ101 ratio · BQ102 count/size limits · BQ103 encrypted · BQ104 corrupt CRC · BQ105 duplicate names · BQ106 special entry · BQ107 nested archive · BQ108 invalid ZIP · BQ109 unsupported compression · BQ110 overlapping entries · BQ111 oversized metadata |
| Manifest | BQ200 missing · BQ201 invalid · BQ202 declared file missing · BQ203 undeclared · BQ204 hash mismatch · BQ205 size mismatch · BQ206 unsafe/duplicate/self-referencing path |

Every rule has a stable ID and configurable severity (`error`, `warning`, `info`).

## Resource limits and output safety

Normative requirements live in [threat-model.md](threat-model.md). Both are defaults that users
may tighten; ceilings may not be disabled silently.

## Reports

Versioned JSON schema (`schema_version`), Markdown, and text. Deterministic ordering; paths are
relative to the scan root; the target is reported by basename only.
