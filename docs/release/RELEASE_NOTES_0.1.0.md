# Release notes: Bookish QA 0.1.0

**Status: release candidate. Not tagged, not published.** Nothing in this document is true of the
public internet until the maintainer publishes it.

Bookish QA is a local, read-only, command-line tool that checks a folder or ZIP file before you ship
it. Version 0.1.0 is the first release: Phase 1, the core engine.

## What is in it

- `bookish-qa scan PATH` for directories and ZIP archives (never extracted), 26 rules (BQ001-BQ010,
  BQ100-BQ108, BQ200-BQ206).
- Policy options: `--require`, `--allow`, `--max-file-size`, `--fail-on`, `--require-complete`,
  and an explicit, strict TOML `--config` file.
- Manifests: `manifest generate` and `scan --manifest` (sizes and SHA-256).
- Reports: text, Markdown (inert code spans) and versioned JSON with a published schema.
- Safe output: never overwrites, never writes inside the scanned input, no partial files.
- Exit codes 0 / 1 / 2 / 3 / 130.
- Python 3.11+ standard library only. No runtime dependencies. No network code.

Full list: [CHANGELOG.md](../../CHANGELOG.md).

## What it is not

Not a malware scanner, not a secret scanner (it flags suspicious *file names* and never reads those
files), not an EPUB/PDF validator, and not a security boundary against a hostile process that modifies a
folder while it is being scanned (KL-015). A clean report means "no problems found by these checks".

## Defects found and fixed during the final audit

| ID | Severity | Defect | Resolution |
|---|---|---|---|
| D-1 | Medium | Closing the output pipe early (`... | head`) reported an "internal error" | Handled; exit 3, one-line message |
| D-2 | Low | Ctrl-C printed a traceback | Exit 130, `bookish-qa: interrupted` |
| D-3 | Low | BQ001 flagged `py.typed` (empty by design) | Exempted; found by scanning the project's own wheel |
| D-4..D-6 | Low | Documentation drift (stale status, non-existent rule IDs, reused requirement ID) | Corrected; drift tests added |

No Critical or High defect was found. See [qa-evidence/M6.md](../dev/qa-evidence/M6.md).

## Known limitations that matter most

- KL-006: private vulnerability reporting must be enabled by the maintainer before publication.
- KL-015: directory containment is best-effort against a concurrent attacker.
- KL-070: the new `installed` CI job has only been run locally until the branch is pushed.
- Measured on one Windows host; other platforms are covered by CI test runs, not by benchmarks (KL-025).

Full list: [KNOWN_LIMITATIONS.md](../dev/KNOWN_LIMITATIONS.md).

## Upgrading

There is nothing to upgrade from. The 0.x series may change behaviour between minor versions; any
incompatible change will be listed in the changelog.
