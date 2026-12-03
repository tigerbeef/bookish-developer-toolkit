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

## ADR-008 — Child links are recorded, never followed; only the root is resolved
- **Decision:** `lstat` semantics below the root. Symlinks, junctions and name-surrogate reparse
  points (tags `0xA000000C`, `0xA0000003`) become `SYMLINK` entries (BQ009); targets are not read
  or reported. The user-supplied root may itself be a link and is resolved exactly once.
- **Consequences:** A scan cannot leave the root through a link. Other reparse points (e.g. cloud
  placeholders) are treated as ordinary entries (KL-019).

## ADR-009 — Readability is probed with a read-only, non-blocking, no-follow `open`
- **Decision:** For each regular file: `os.open(O_RDONLY|O_NOFOLLOW|O_NONBLOCK|...)`, `fstat` must
  report a regular file of the listed size, then close. Contents are never read.
- **Consequences:** BQ010 detects permission problems and type/size changes mid-scan. Cost: one
  open per file (not yet benchmarked, KL-025).

## ADR-010 — Output is sanitised against terminal injection
- **Decision:** File names are attacker-controlled. Every dynamic string is rendered through
  `sanitize()`; non-printable characters (controls, ESC, bidi overrides, lone surrogates) become
  visible escapes. Streams use `errors="backslashreplace"`.
- **Consequences:** Reports are safe to print; names with such characters appear escaped.

## ADR-011 — Error text is path-free
- **Decision:** `describe_error()` maps `OSError`s to short fixed phrases; exception messages are
  never forwarded. The CLI maps unexpected exceptions to exit 3 with only the exception type
  (full traceback only with `BOOKISH_QA_DEBUG`).
- **Consequences:** Less diagnostic detail by default, no leakage of absolute paths.

## ADR-012 — Exit semantics for `scan`
- **Decision:** `--fail-on {error,warning,info,never}` (default `error`). 0 = pass, 1 = findings at
  or above gate, 2 = usage error (argparse), 3 = input error/limit/internal error. BQ010 is an
  error, so incomplete scans fail by default.

## ADR-013 — BQ004 uses built-in heuristic lists with template exemptions
- **Decision:** Fixed name patterns (see rules.md); `*.key` deliberately excluded (Apple Keynote);
  `.example/.sample/.template/.dist` suffixes exempt. Configurability deferred to M4.
- **Consequences:** Possible false positives/negatives until configuration exists (KL-020).

## ADR-014 — Read-only is enforced by tests, not only by convention
- **Decision:** `read_only_guard()` (blocks write opens, mutating `os.*`, `os.read`, builtin
  `open`) wraps real scans; content-aware before/after snapshots; static source tripwires.

## ADR-015 — Own ZIP parser instead of `zipfile`
- **Decision:** parse the End-of-Central-Directory and central directory ourselves; do not import
  `zipfile`/`tarfile`. Checked by a test.
- **Why:** `zipfile` loads the whole central directory on open and trusts header sizes; limits must
  be applied before anything large is read, and on streamed bytes.
- **Consequences:** more code to maintain and fuzz. Unsupported: split archives, prepended data
  (self-extracting), trailing data after the comment.

## ADR-016 — Hostile archives are findings, non-ZIP input is an input error
- **Decision:** limit hits and structural damage become BQ102/BQ108 findings (exit 1), so a report
  explains why. A file with no ZIP signature and no end record raises `InputError` (exit 3).

## ADR-017 — Rule scoping by source kind
- **Decision:** rules declare the inventory kinds they apply to. BQ009/BQ010 are directory-only;
  BQ001/BQ002/BQ004 run on both.

## ADR-018 — BQ109-BQ111 folded into BQ108/BQ102
- **Decision:** the user-approved M2 scope is BQ100-BQ108, so unsupported-method, overlap and
  oversized-metadata conditions are reported under BQ108/BQ102 rather than new IDs.

## ADR-019 — Directory containment is documented as best-effort (KL-015)
- **Decision:** no complete-containment claim; fd-based POSIX traversal deferred to M6.
- **Why:** it cannot be verified on the Windows development host and would be untested code in a
  safety-critical path; residual impact is limited because the scanner never reads contents.

## ADR-020 — Placeholder-like files are never opened
- **Decision:** files with reparse/offline/recall attributes are listed, not probed, to avoid
  unintended cloud downloads.

## ADR-021 - Completeness is a first-class result
- **Decision:** unverified content (encryption, unsupported method/feature, budgets, damage) makes a scan `INCOMPLETE`; `--require-complete` can fail on it. A pass is never presented as full validation.

## ADR-022 - Cooperative wall-clock budget with injectable clock
- **Decision:** default 60 s, checked between chunks/entries; clock injected so tests are deterministic.
- **Consequences:** cannot preempt a single blocking call (KL-032); no threads or signals (portability, zero dependencies).

## ADR-023 - Keep the custom parser; verify against the spec and `zipfile`
- **Decision:** retain the bounded parser (ADR-015); `zipfile` is a test-time oracle only. Where we differ we are stricter, never more lenient.

## ADR-024 - `safefs` refuses rather than degrades (KL-015)
- **Decision:** contained opens only; unsupported platform raises `ContainmentUnavailableError`, no uncontained fallback. Supersedes ADR-019 for content reads; directory enumeration stays best-effort.

## ADR-025 - Ratio limit unchanged
- **Decision:** keep 100:1 above 1 MiB and document the false-positive class (KL-038) rather than weaken bomb detection.

## ADR-026 - Hashing is a separate stage; rules stay pure
- **Decision:** `hashing.py` runs between inventory and rules and annotates entries (`sha256`, `unhashed`); rules never read files. Directories hash only same-size candidates through `safefs`; ZIP hashes come from the verified stream.
- **Why:** keeps rules testable without a filesystem and keeps every content read on the contained path (ADR-024).

## ADR-027 - Policy rules are opt-in via CLI until M4
- **Decision:** BQ003/BQ006/BQ007 do nothing without `--require/--allow/--max-file-size`; the same `ScanConfig` fields will be filled from TOML in M4. No invented defaults for what a product "must" contain.

## ADR-028 - Own glob matcher
- **Decision:** `fnmatch` lets `*` cross `/` and `pathlib.match` semantics vary by Python version, so `globs.py` defines one behaviour (segment-wise, `**`, case-sensitive) using DP, linear in pattern x path. Found during testing: the first, recursive version was exponential on repeated `**`.

## ADR-029 - Unhashed is incomplete, not an error
- **Decision:** a file that cannot be hashed (cap, budget, containment refusal, read error) is recorded and makes the scan INCOMPLETE, rather than raising BQ010 or being skipped, so a large legitimate file cannot fail the default gate while a gap is still never presented as a pass.

## ADR-030 - Detect files that change while being hashed
- **Decision:** `sha256_contained` takes `expected_size` (the listed size) and compares it, and size/mtime before vs after the streamed read, with the bytes read; a mismatch raises `FileChangedError`, recorded as `unhashed` ("file changed while it was being hashed") and making the scan INCOMPLETE. No digest of a possibly mixed-version file is ever used.
- **Why:** a duplicate verdict from a half-written file would be a silent wrong answer. The check costs two `fstat` calls on the open descriptor. Same-size same-mtime rewrites remain undetectable (KL-045, KL-051).

## ADR-031 - Configuration is explicit, closed and ceiling-bounded
- **Decision:** TOML is read only via `--config` (never discovered inside a scanned product), through `safefs`, <= 64 KiB, strict UTF-8, closed schema with `schema_version = 1`; unknown tables/keys and wrong types are errors (exit 2). Every limit has a hard ceiling enforced at the CLI/TOML boundary in `config.validate`, applied to the merged result so CLI flags cannot exceed it either. CLI options override the file; list options replace, not extend.
- **Why:** a product that can change how it is judged defeats QA; no silent unbounded limits. Ceilings are not in the library scanner because existing tests use tiny limits (KL-057).

## ADR-032 - Safety rules are re-gradable but not removable
- **Decision:** BQ010, BQ100-102, BQ104-106, BQ108, BQ201 and BQ206 cannot be set to `off`; any rule that is off is listed in every report.
- **Why:** a clean report must not be producible by silencing integrity checks, and a reader must be able to see what was not checked.

## ADR-033 - Manifest schema v1 and the BQ201/BQ206 split
- **Decision:** `{schema, schema_version, hash_algorithm, files:[{path,size,sha256}]}`; strict (duplicate keys, NaN, unknown keys, bool/float sizes, uppercase hashes rejected; <= 16 MiB, 1,000,000 entries). Structural/schema faults invalidate the whole manifest (BQ201, verification skipped, scan INCOMPLETE); per-entry path faults, duplicates and self-references (BQ206) exclude only those entries.
- **Why:** a manifest that cannot be trusted structurally must not produce partial verdicts, while one bad path should not hide the rest.

## ADR-034 - External manifests only; nothing in a manifest is opened by path
- **Decision:** the manifest is a separate file (`--manifest` or `[manifest] path`); a manifest inside the product is not discovered and a manifest inside a ZIP is not read (KL-058). If it lies inside the scanned directory it is exempt from BQ203 and a declaration of it is BQ206.
- **Why:** removes the self-reference and trust-the-product problems; entries are only compared to the inventory.

## ADR-035 - `safeout` is the only writer; no `--force`
- **Decision:** `manifest generate --output` is the only write in the package. Exclusive temp file, fsync, non-replacing publish (`os.link` POSIX / `os.rename` Windows), pinned parent handle on Windows, `O_NOFOLLOW` descriptor walk on POSIX, parent symlinks/junctions refused, output inside the source refused, name validation, cleanup on error. An invariant test enforces that only `safeout` creates files and only the CLI imports it.
- **Why:** the threat model's `--force` was dropped: overwriting is the riskiest write and nothing requires it.

## ADR-036 - Hashing reads exactly the listed size (KL-050)
- **Decision:** `sha256_contained(..., expected_size)` reads at most `expected_size` bytes and compares size/mtime before and after; the budget is charged by listed size in (size, path) order, so total bytes read never exceed `hash_total_bytes`.
- **Why:** removes the one-file overshoot and makes the budget a true bound.

## ADR-037 - Generation refuses rather than emits a partial manifest
- **Decision:** `manifest generate` fails (exit 3, nothing written) on any link/special file, entry error, unhashed file, unsafe or duplicate path, or damaged/limit-hit archive.
- **Why:** a manifest that silently omits content would certify an incomplete product.

## ADR-038 - Explicit manifest nesting limit, enforced before parsing
- **Decision:** a manifest nested deeper than 8 levels (the schema needs 3) is rejected as BQ201 by a linear pre-scan that ignores bracket characters inside JSON strings, before `json.loads` runs. The `RecursionError` handler remains as defence in depth.
- **Why:** CI showed Python 3.14's `json` parses 100,000-level nesting without `RecursionError`, so safety had depended on interpreter behaviour. The limit is now ours and identical on every supported version.
- **Cost:** about 1 s per 11.6 MB (KL-061). Tests: the guard fires before `json.loads` (monkeypatched to fail), exact boundary, bracket characters inside strings do not count.

## ADR-039 - One report dictionary, many renderers; one gate definition
- **Decision:** `reporting.data.build_report` produces a plain dictionary (findings re-sorted by `Finding.sort_key`, counts, completeness, verdict). JSON and Markdown are rendered from it; `is_failure`/`exit_code` is the only definition of the gate and is used by the CLI, the text report and the JSON `result` block.
- **Why:** two formats built separately drift (different counts, order or verdict). Tests assert the JSON verdict equals the process exit code for every combination of `--fail-on` and `--require-complete`.

## ADR-040 - JSON report v1: closed schema, deterministic, ASCII, packaged
- **Decision:** `schema = "bookish-qa-report"`, `schema_version = 1`, every object closed (`additionalProperties: false`), sorted keys, two-space indent, `ensure_ascii`, trailing LF, no timestamps. The schema file ships in the package and `bookish-qa schema` prints it. Tests validate reports with a small in-repo validator (no dependency) that is itself tested against deliberately broken documents.
- **Why:** reproducible CI artefacts and diffs; a closed schema lets consumers reject unknown versions; ASCII escaping makes the document safe to print even though names are untrusted. A full third-party validator would add a development dependency for little gain (KL-065).

## ADR-041 - Markdown: untrusted text only inside code spans
- **Decision:** names, paths, messages, hints and reasons are sanitised (control, bidirectional and unassigned characters and lone surrogates become visible escapes) and placed in code spans with a fence longer than any backtick run; tables contain only integers; headings and labels are fixed text.
- **Why:** backslash-escaping Markdown is renderer-dependent and easy to get wrong (autolinks, raw HTML, reference definitions). A code span is inert in every CommonMark renderer. Trade-off: messages are not formatted text (KL-064). Property tests round-trip arbitrary text through an independent code-span reader; hypothesis found and fixed two edge cases (empty text, all-space text).

## ADR-042 - `scan --output` reuses `safeout`; format and output are CLI-only
- **Decision:** `scan --output FILE` writes the rendered report with `safeout.write_new_file(protected=[input])` (no overwrite, never inside the scanned directory or over the scanned archive). Stdout then carries a single confirmation line. `--format`/`--output` are not configurable in the TOML file. The M4 invariant is narrowed, not removed: only the CLI imports `safeout`, `scan` calls it exactly once and only under `if args.output:`.
- **Why:** one writer, one set of rules, already verified on three platforms. A shared configuration file must not be able to choose where reports are written. Exit codes are identical with and without `--output`; a refused output path is exit 3.

## ADR-043 - A closed pipe and Ctrl-C are handled, not reported as internal errors (M6, D-1, D-2)
- **Decision:** `BrokenPipeError` during output exits 3 with `bookish-qa: error: output closed before the report was written` and points stdout at the null device so the interpreter's final flush is silent; `KeyboardInterrupt` exits 130 with `bookish-qa: interrupted`. Neither prints a traceback. 130 is outside the documented 0-3 contract and is documented as the conventional interrupt status.
- **Why:** the M6 probe showed `scan | head` produced "internal error ... please report it", which sends users to file bug reports for ordinary shell use. Exit 3 keeps "the report was not delivered" distinct from a clean pass.
- **Cost:** the one `os.open` in `cli.py` (`os.devnull`, write-only) is an allowed exception in the invariant test, which asserts that it is the only one and that it opens only the null device.

## ADR-044 - BQ001 exempts `py.typed` (M6)
- **Decision:** `py.typed` joins `.gitkeep`, `.keep`, `.nojekyll` and `__init__.py` as a conventionally empty file.
- **Why:** scanning the project's own wheel produced a BQ001 warning for the PEP 561 marker, which is empty by definition. A tool that flags its own release artefact is a credibility defect.

## ADR-045 - Documentation is tested against the code (M6)
- **Decision:** `tests/test_rule_catalogue.py` requires every registered rule to fire through the real scanner and requires `docs/rules.md` (ID and default severity) and `docs/architecture.md` to match the registry. `tests/test_examples.py` parses every `bookish-qa` command in a fenced block of the README and `docs/` with the real argument parser, and exercises `examples/`.
- **Why:** the M6 audit found stale "planned" statuses and rule IDs that never existed (BQ109-BQ111). Drift of that kind recurs unless a test fails.

## ADR-046 - The release artefacts are installed in a clean environment and scanned by the tool itself (M6)
- **Decision:** `benchmarks/release_check.py` builds the wheel and sdist, runs `twine check --strict`, installs only the wheel into a fresh virtual environment, runs the installed CLI, asserts no networking module is imported and no runtime dependency is declared, and scans the wheel (a ZIP) and the unpacked sdist (a directory) with `--require-complete --fail-on warning`. The CI `build` job runs it, and an `installed` job repeats it on Ubuntu, macOS and Windows with Python 3.11 and 3.14.
- **Why:** unit tests run against the source tree and an editable install, not against what a user receives. Self-scanning found a real false positive (ADR-044).
- **Limitation:** only the local Windows run existed when M6 was committed (KL-070). The sdist is scanned after extraction, because `.tar.gz` is not a supported input (KL-071).

## ADR-047 - README links are absolute (M6)
- **Decision:** links in `README.md` point to `https://github.com/tigerbeef/bookish-developer-toolkit/blob/main/...`.
- **Why:** the README is the package's long description on PyPI, where relative links do not resolve. The links work once the branch is merged to `main`; until then they point at a branch that lacks the new files.

## ADR-048 - The flawed example bundle is generated, not committed (M6)
- **Decision:** `examples/clean-bundle/` is committed; the flawed bundle and flawed ZIP are produced by `examples/make_flawed_bundle.py` into a directory the user names, and the script never overwrites.
- **Why:** committing a `.env`, a `Thumbs.db` or a ZIP with a `../` entry would trip the repository's own secret tripwire and violate the rule against committed hostile archives (CONTRIBUTING). Generating them keeps the repository clean and the examples tested (`tests/test_examples.py`).

## ADR-049 - Version 0.1.0 is Alpha, and nothing is published without separate authorization (M6)
- **Decision:** the source version is `0.1.0` and the trove classifier is `Development Status :: 3 - Alpha`. Tagging, a GitHub release, a PyPI upload and merging to `main` each require explicit maintainer authorization; none was done in M6.
- **Why:** Alpha states honestly that interfaces such as the text report may still change; the JSON schema (`schema_version` 1) is the stable machine contract.

## ADR-050 - The macOS CI failure is fixed in the harness; output safety is not relaxed (M6)
- **Decision:** the failing `installed` jobs were fixed by resolving the check script's temporary directory, not by changing `safeout`. Output reached through a symlinked ancestor remains refused. Failing checks must print exit code, stdout and stderr, and a refusal check must first prove the original output exists. A CLI-level regression test pins the link-refusal and real-path-success behaviour.
- **Why:** the refusal is the intended defence against redirected output (KL-055, ADR-024 area); making the product follow links to satisfy a test script would trade a security guarantee for convenience. The root cause was proved by an A/B run on the same runners (unresolved path failed, resolved path passed). The earlier "refusal" check had passed for the wrong reason, which is why preconditions are now asserted.
- **Consequences:** KL-073 records the usability cost; the troubleshooting page already tells macOS users to use real paths.
