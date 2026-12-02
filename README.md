# bookish-developer-toolkit
Open-source tools for digital productivity, automation, and template development.

## Bookish QA

**Bookish QA** (`bookish-qa`) is a local-first, open-source quality assurance toolkit for digital
products: templates, ebooks, software packages and downloadable bundles. It is being built to
help creators and developers find problems *before* they release.

> **Status: pre-alpha (milestone M4, not yet pushed or released).** Implemented: read-only scanning
> of **directories and ZIP archives** (archives are never extracted) with 26 rules, duplicate-content
> detection, strict TOML configuration, manifest verification (BQ200-BQ206) and deterministic
> `manifest generate`, with a text report. **Not yet implemented:** JSON/Markdown reports. Tests have
> been executed locally on Windows; macOS/Linux results come from CI only after a push.
> The package is not published on PyPI.
> See [docs/rules.md](docs/rules.md) and [docs/dev/MILESTONES.md](docs/dev/MILESTONES.md).

### Design principles

- **Read-only by default.** A scan never modifies, moves or deletes your files. Output is written
  only when you explicitly ask for it, and never over an existing file or inside what you scan.
- **Local-first.** Your files stay on your machine. The package contains no network code, and a
  test enforces that it does not import networking modules.
- **Safe archive inspection.** ZIP files are inspected in memory with strict, streamed resource
  limits. They are never extracted.
- **Zero runtime dependencies.** Standard library only (Python 3.11+), so it is easy to audit.
- **Cross-platform.** Windows, macOS and Linux are first-class targets.

### Planned for Phase 1 (v0.1.0)

File and directory validation, ZIP inspection, SHA-256 duplicate detection, configurable rules,
missing/empty file detection and manifest validation (done as of M4); JSON and Markdown reports (M5).
Details: [docs/architecture.md](docs/architecture.md) and
[docs/dev/MILESTONES.md](docs/dev/MILESTONES.md).

### Try it (from source)

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
.venv\Scripts\bookish-qa scan path\to\folder
.venv\Scripts\bookish-qa scan path\to\folder --fail-on warning
.venv\Scripts\bookish-qa scan path\to\bundle.zip
```

Exit codes: `0` pass · `1` findings at/above `--fail-on` (default `error`) · `2` usage error ·
`3` unreadable input, refused output or internal error. `2` also covers an invalid configuration file. `manifest generate` writes one new file, never overwrites, and refuses output inside the source. `--require`, `--allow` and `--max-file-size` enable the policy rules (BQ003/BQ006/BQ007). `--require-complete` also fails (exit 1) when parts of the input
could not be verified (encrypted, unsupported, over a limit); the report always says whether inspection was complete. Reports show scan-root-relative paths only.

### Documentation

| Document | Purpose |
|---|---|
| [docs/rules.md](docs/rules.md) | Rules: implemented vs planned |
| [docs/configuration.md](docs/configuration.md) | TOML configuration, limits, ceilings |
| [docs/manifest.md](docs/manifest.md) | Manifest schema, validation, generation |
| [docs/architecture.md](docs/architecture.md) | Design, rule catalogue, exit codes |
| [docs/threat-model.md](docs/threat-model.md) | Archive limits, output-path safety, threats |
| [docs/research/competitive-analysis.md](docs/research/competitive-analysis.md) | Existing tools, sourced |
| [docs/dev/](docs/dev/) | Development register, milestones, decision log, known limitations, QA evidence |
| [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) | Contributing and vulnerability reporting |

### License

MIT. See [LICENSE](LICENSE).

### Scope note

Bookish QA is an independent project. It contains no proprietary Bookish Marketplace products,
files, credentials or business assets, and none are used in its tests, fixtures or examples.
