# Architectural decision log

Format: context → decision → consequences. Status: Accepted unless noted.

## ADR-001 — Python 3.11+, standard library only
- **Context:** The tool inspects untrusted input; fewer dependencies means a smaller audit and
  supply-chain surface. `tomllib` (3.11+) removes the need for a TOML dependency.
- **Decision:** `requires-python >=3.11`; `dependencies = []`. Dev tools are optional extras.
- **Consequences:** Python 3.10 and older excluded. Any runtime dependency needs a new ADR.

## ADR-002 — Source abstraction; rules are pure
- **Decision:** `DirSource` and `ZipSource` yield `Entry` objects; rules consume an inventory and
  never touch the filesystem.
- **Consequences:** Folder and ZIP scans share rules and tests; safety logic is centralised in
  sources.

## ADR-003 — Archive limits are enforced on streamed bytes, with EOCD pre-flight
- **Context:** Header sizes can lie; `zipfile` reads the whole central directory on open.
- **Decision:** Implement requirements R-01..R-09 in `docs/threat-model.md`; decompress only
  STORED/DEFLATE in 64 KiB chunks; never extract.
- **Consequences:** Some valid but unusual archives (BZIP2/LZMA, huge entry counts) are reported
  rather than fully inspected.

## ADR-004 — Output is opt-in, exclusive, and never near inputs
- **Decision:** Requirements O-01..O-07: no overwrite by default, never over or inside inputs,
  no symlink/reparse-point traversal, atomic exclusive creation, manifest never lists itself.
- **Consequences:** Users must choose an output location outside the scanned target.

## ADR-005 — Package identity: `bookish-qa`
- **Context:** PyPI JSON endpoint returned 404 for `bookish-qa` on 2026-12-01.
- **Decision:** Distribution `bookish-qa`, import `bookish_qa`, CLI `bookish-qa`. Not reserved or
  published; publishing needs explicit maintainer authorization.
- **Consequences:** Availability can change before first publish; re-check at release time.

## ADR-006 — Strict separation from proprietary Bookish Marketplace assets
- **Decision:** No proprietary files in this repo or its tests/fixtures/examples; fixtures are
  synthetic and generated at test time; `.gitignore` blocks archives and secret-like files;
  tripwire tests scan for credential-like content; PR template and CONTRIBUTING state the rule.
- **Consequences:** Real-world testing against private bundles must happen outside this repo.

## ADR-007 — Existing repository and history are authoritative
- **Decision:** Work on the existing `tigerbeef/bookish-developer-toolkit` clone on a local
  feature branch; no history rewrite, no unrelated history; no push without authorization.
