# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). The 0.x series may still change behaviour between minor
versions; incompatible changes will be listed here.

## [Unreleased]

Nothing yet.

## [0.1.0] - release candidate (not yet published)

First release: Phase 1, the core engine. Developed in milestones M0 to M6; every milestone passed CI on
Linux, macOS and Windows (Python 3.11 to 3.14) before the next began. The version number is `0.1.0`
in the source; no tag, GitHub release or PyPI upload exists until the maintainer publishes them.

### Added
- **Scanning** (`bookish-qa scan PATH`): read-only inspection of a directory or a ZIP archive.
  Directories: child links, junctions and reparse points are reported and never followed. ZIPs: a
  purpose-built, bounded parser; archives are never extracted, and limits apply to bytes actually
  streamed (entry count, central-directory size, per-entry and total size, compression ratio, time).
- **26 rules** with stable IDs and default severities: BQ001-BQ010 (files and directories), BQ100-BQ108
  (ZIP archives), BQ200-BQ206 (manifests). See `docs/rules.md`.
- **Duplicate detection** by SHA-256 (BQ005), with per-file and total hashing budgets; files that change
  while being read are never reported as hashed.
- **Policy rules** (opt-in): `--require` (BQ003), `--allow` (BQ006), `--max-file-size` (BQ007).
- **Configuration** (`--config FILE`): strict, closed-schema TOML; explicit only (never discovered);
  hard ceilings on every limit; severity re-grading and switching rules off (protected rules cannot be
  switched off; disabled rules are listed in every report).
- **Manifests**: `manifest generate SOURCE --output FILE` (deterministic) and `scan --manifest FILE`
  (BQ200-BQ206) for directories and ZIPs.
- **Reports**: `--format text|json|markdown` and `--output FILE`. JSON has a versioned, closed schema
  (`bookish-qa schema` prints it), deterministic ordering and ASCII-only output. Markdown puts every
  untrusted string in an inert code span. Reports contain scan-root-relative paths only.
- **Complete versus incomplete inspection** is explicit in every format; `--require-complete` turns an
  incomplete inspection into exit code 1.
- **Safe output**: `--output` and `manifest generate --output` never overwrite, never write inside the
  scanned input, refuse linked parent directories, publish atomically and leave no partial file.
- **Exit codes**: 0 pass; 1 findings at or above `--fail-on` (or incomplete with `--require-complete`);
  2 usage or configuration error; 3 unreadable input, refused output or internal error; 130 Ctrl-C.
- **Documentation**: quickstart, installation, CLI reference, rule catalogue, configuration, manifest
  specification, report schema, CI guide, troubleshooting, threat model, known limitations,
  architecture and decision log; synthetic example bundles, an example configuration and an example
  GitHub Actions workflow in `examples/`.
- **Quality evidence**: 856 automated tests (unit, integration, golden-file, property-based,
  regression, security, fuzz), 93.9 % line-and-branch coverage, a re-runnable mutation check of 43
  security controls, an input-mutation fuzz campaign, end-to-end benchmarks, and a clean-install
  release check (`benchmarks/`). See `docs/dev/qa-evidence/M6.md`.

### Fixed (found by the M6 audit)
- Closing the output pipe early (`bookish-qa scan x | head`) no longer reports "internal error
  (BrokenPipeError); please report it"; it exits 3 with a one-line message and no traceback.
- Ctrl-C no longer prints a traceback; it exits 130 with `bookish-qa: interrupted`.
- BQ001 no longer flags `py.typed` (the PEP 561 marker, empty by design). Found by scanning the
  project's own wheel with Bookish QA.
- Documentation drift: stale "planned" status, rule IDs BQ109-BQ111 that do not exist, and a reused
  requirement ID in the threat model were corrected; tests now fail if the rule catalogue or any
  documented command disagrees with the code.

### Security
- Report injection: terminal escape sequences, bidirectional overrides, newlines and Markdown or HTML
  in file names cannot affect text, JSON or Markdown reports.
- Manifest nesting is limited explicitly (8 levels) before parsing, independent of the Python version.
- Supply chain: the build and CI workflows pin every action to a full commit SHA, request only
  `contents: read`, and never publish. There are no runtime dependencies.
