# Proposed GitHub Release text for v0.1.0

**Draft. Do not create the release or tag until the maintainer decides.** Suggested title:
`Bookish QA 0.1.0`. Mark it as a pre-release if the maintainer prefers.

---

## Bookish QA 0.1.0

First release of **Bookish QA**: a local, read-only command-line tool that checks a folder or ZIP file
before you ship it (templates, ebooks, software packages, downloadable bundles).

It reports empty and duplicate files, files that should not ship (such as a `.env`), required files
that are missing, names that break on Windows or macOS, and ZIP files that are damaged or unsafe to
open. It can also verify a product against a manifest of file sizes and SHA-256 hashes.

```bash
python -m pip install bookish-qa      # once published; until then: pip install the attached wheel
bookish-qa scan path/to/folder
bookish-qa scan path/to/bundle.zip --fail-on warning --require-complete
```

Highlights:

- 26 rules with stable IDs; text, Markdown and versioned JSON reports.
- Scans never modify your files; ZIPs are inspected in memory, never extracted.
- Says so when it could not check something (incomplete inspection), and can fail on it.
- Python 3.11+ standard library only; no runtime dependencies; no network access.
- Tested in CI on Linux, macOS and Windows with Python 3.11 to 3.14.

Limits, stated plainly: not a malware or secret scanner, does not validate EPUB/PDF internals, and is
not a security boundary against someone changing a folder while it is scanned.

Documentation: README, quickstart, CLI reference, rule catalogue, threat model and known limitations
are in the repository. Changelog: `CHANGELOG.md`. Security reports: see `SECURITY.md`.

Assets: the wheel and source distribution built by the release process, with their SHA-256 checksums
listed below (fill in from the real build at release time).

---

Before publishing this text, replace "tested in CI" with the run link of the exact commit that is
tagged, and confirm every statement above is still true.
