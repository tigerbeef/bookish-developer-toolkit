# Competitive analysis

Retrieved: 2026-12-01. Claims below come from each project's own README/docs page as read on that
date (URLs given). Where I only saw a search snippet, the tool is marked **not reviewed**.
This document makes **no claim of market uniqueness**; it records what adjacent tools document
and where Bookish QA hopes to be useful. Re-verify before any public positioning.

## Tools reviewed from primary documentation

| Tool | License (per page) | What its docs say it does | Source |
|---|---|---|---|
| **bagit-python** | CC0 (public domain dedication shown) | Library and CLI for BagIt packages: create bags, `--validate`, `--fast` (structure + payload-oxum), parallel processing, SHA-256/512 by default. Validation errors are typed: `ChecksumMismatch`, `FileMissing`, `UnexpectedFile`. | <https://github.com/LibraryOfCongress/bagit-python> |
| **check-manifest** | MIT | Checks a Python project's `MANIFEST.in` against version control and a built sdist; can update `MANIFEST.in`; configurable ignore list; pre-commit hook. | <https://github.com/mgedmin/check-manifest> |
| **check-wheel-contents** | MIT | Lints Python wheels with checks W001–W202, including `.pyc` files (W001), duplicate files by content (W002), empty library/wheel (W007/W008), and package-tree comparison (W101/W102). TOML/INI config with `select`/`ignore`. Requires Python 3.10+. | <https://github.com/jwodder/check-wheel-contents> |
| **jdupes** | not verified in this pass | Identifies duplicates and can act on them (delete, hard link, symlink, block-level dedupe). Documents exact-match only ("100% exact"), data-safety priority, native Windows port. | <https://github.com/jbruchon/jdupes> |
| **EPUBCheck** | BSD-3-Clause | Official W3C-sponsored conformance checker for EPUB 2/3, Java CLI and library; JSON report option shown in its Docker example. | <https://github.com/w3c/epubcheck> |
| **FolderManifest** | **Proprietary, paid** (trial; $59 lifetime or $7/month per its page) | Desktop app with a CLI: `generate`/`verify` manifests (md/json/html, SHA-256), duplicate finding with reversible clean-up, folder compare, organize, archive to local/S3/Drive; stable exit codes; JSON envelope for agents. Page lists OS support inconsistently ("Windows & Linux" vs "Windows, macOS, Linux"). | <https://www.foldermanifest.com/docs/cli> |

## Not reviewed from primary docs (snippet-only or unvisited)

fdupes, rmlint, czkawka, dupeGuru, publint, twine check, lean-package-validator, Frictionless,
ClamAV, gitleaks, trufflehog. Earlier statements about these in chat were from general knowledge
and search snippets and should not be cited.

## What the reviewed docs do **not** mention (not proof of absence)

- None of the reviewed READMEs describes streamed decompression limits, zip-slip/bomb handling,
  or "never extract" guarantees for ZIP inspection. Absence in a README does not mean the
  behaviour is absent in code; it has not been tested.
- Content-based checks are mostly **format-specific** (wheels, sdists, EPUB, BagIt) or **single
  purpose** (duplicates, manifests).
- FolderManifest shows real demand for generate/verify/dedupe workflows but is closed-source and
  commercial, which leaves room for a permissive open-source option.

## Overlap to respect

- **Manifest verification overlaps bagit-python** (missing / unexpected / checksum mismatch).
  Planned response: keep Bookish's JSON manifest minimal and plan BagIt/`sha256sum` import for
  Phase 2 rather than competing on fixity.
- **Duplicate and empty-file checks overlap check-wheel-contents** (for wheels). Bookish targets
  non-Python bundles and both folder and ZIP inputs.

## Working positioning hypothesis (to be validated, not a marketing claim)

A zero-dependency, permissively licensed, read-only CLI that applies the same configurable rules
to a folder **or** a ZIP, with explicit archive resource limits and safe-output guarantees, aimed
at creators shipping downloadable bundles. Differentiation is a *combination* of properties; no
single property is claimed as unique.
