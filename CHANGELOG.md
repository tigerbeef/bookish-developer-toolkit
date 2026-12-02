# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/) once v0.1.0 is released.

## [Unreleased]

### Added (M1)
- `bookish-qa scan PATH [--fail-on]`: read-only directory scanner; child links, junctions and
  reparse points are reported and never followed.
- Rules BQ001, BQ002, BQ004, BQ009, BQ010; deterministic, terminal-injection-safe text report
  with scan-root-relative paths only.
- Exit codes 0/1/2/3 and a last-resort internal-error guard.
- Tests: read-only guard, content-aware snapshots, hostile-input, junction/symlink, privacy.

### Added
- M0 scaffold: `src/` package layout, `bookish-qa --version`, strict lint/type/test tooling,
  GitHub Actions CI (build only; no publishing), and project registers under `docs/dev/`.
- Design docs: architecture, threat model, sourced competitive analysis.
- Repository tripwire tests: no network imports, no credential-like files or strings.
