# Known limitations register

| ID | Limitation | Impact | Plan |
|---|---|---|---|
| KL-001 | M0 has no scanner; `bookish-qa` only supports `--version`/`--help`. | None yet usable | M1 |
| KL-002 | CI workflow has never run on GitHub (requires a push, not authorized). Only local equivalents were run. | Workflow syntax/matrix errors possible | Verify after authorized push |
| KL-003 | Actions pinned by major tag, not commit SHA. Action versions not independently verified as latest. | Supply-chain hardening incomplete | Pin SHAs before v0.1.0 |
| KL-004 | Local verification used Python 3.11.0 on Windows only. 3.12–3.14, macOS and Linux are untested locally. | Cross-platform claims unproven | CI matrix after push |
| KL-005 | PyPI name availability is a point-in-time check; nothing is reserved. | Name could be taken | Re-check before publishing |
| KL-006 | `SECURITY.md` relies on GitHub private vulnerability reporting, which only the maintainer can enable. | No private channel until enabled | Maintainer action |
| KL-007 | Competitive analysis covers six tools from primary docs; others are unreviewed. Behaviour was read, not executed. | Gaps possible | Revisit before public positioning |
| KL-008 | Design-only: threat-model requirements R-01..R-09 / O-01..O-07 are not yet implemented or tested. | Safety unproven until M2/M4 | M2, M4 |
| KL-009 | Python floor 3.11 excludes older distro Pythons. | Narrower audience | Accepted (ADR-001) |
| KL-010 | TOCTOU between inventory and read cannot be fully eliminated for directory scans. | Mitigated, not eliminated | Document in M1 |
| KL-011 | No global git identity on this machine. A repository-local identity (`tigerbeef` + GitHub noreply email, user-approved) is used. | Commits made elsewhere need their own identity | Resolved for this clone |
| KL-012 | Hygiene test is pattern-based and is not a secrets scanner. | Secrets could slip through | Consider gitleaks in CI later |
| KL-013 | `.gitattributes` forces LF; verified that existing LICENSE/README content is unchanged. | — | — |
| KL-014 | Under Windows / CPython 3.11.0 / pytest 9.2, pytest cannot delete its own old temp `*current` symlinks and leaves an unclosed `ScandirIterator`. Two narrow `filterwarnings` ignores keep the suite green. Stuck folders accumulate in the system temp dir. | Local noise only; could mask unrelated pytest cleanup warnings | Re-evaluate on newer Python/pytest; CI uses fresh runners |
| KL-015 | **Directory containment is best-effort, not enforced against a concurrent attacker.** Traversal is path-based. Child links are detected and not followed and each directory is re-checked with `lstat` before descent, but a parent swapped for a link between that check and `scandir` (or between listing and the file probe) can still be followed. Windows `open` has no no-follow flag. Impact is limited: the scanner is read-only and never reads contents, so the worst case is listing names or opening (not reading) an entry outside the root. No claim of complete filesystem containment is made. | Narrow TOCTOU window; needs an attacker who can modify the tree during the scan | Documented rather than shipping untested POSIX fd-based traversal; candidate for M6 once POSIX CI exists |
| KL-016 | Hard links are not detected; each name is a separate file. | Duplicate-looking entries | M3 (duplicates) |
| KL-017 | Windows paths longer than 260 characters get no special long-path handling and may surface as BQ010. | Incomplete scans of deep trees | Evaluate in M6 |
| KL-018 | On Windows, directory-listing sizes can be stale for files being actively written, which can produce a false "size differs" BQ010. | Rare false error | Document; consider retry |
| KL-019 | Cloud placeholders and other reparse points (offline, recall-on-open, recall-on-data-access attributes) are listed with their reported size but never opened, to avoid unintended downloads, so their readability is not probed. The guard is unit-tested with simulated attributes only; no real placeholder was exercised. | Unprobed files; unverified against real placeholders | Test on a real placeholder in M6 |
| KL-020 | BQ004/BQ001 pattern lists and exemptions are built in and not configurable until M4; heuristics (e.g. public `.pem`) can false-positive. | Noise | M4 config |
| KL-021 | The scan is not a point-in-time snapshot; concurrent changes are detected per entry only at probe time. | Inconsistent view possible | Documented; BQ010 reports detected cases |
| KL-022 | M1 is verified on GitHub Actions for ubuntu/windows/macos x Python 3.11-3.14 (see qa-evidence/ci-m1.md). POSIX-only M1 tests ran and passed there. Only these runners/images were exercised; no other OS versions, architectures (besides the runner defaults) or Python implementations. M2 is not yet verified on CI (KL-027). | Narrower than 'all platforms' | Keep CI; widen later |
| KL-023 | Symlink tests skip when the OS denies symlink creation (they ran on this machine). | Coverage varies by environment | CI on Linux/macOS/Windows |
| KL-024 | Scope: directory scans only. No ZIP, config, `--output`, JSON/Markdown reports, `rules` listing or manifests yet. | Features planned, not available | M2–M5 |
| KL-025 | No performance or memory benchmarks. Default limits (1,000,000 entries, depth 256) are untested at scale; one open per file. | Unknown behaviour on huge trees | Benchmark in M6 |
| KL-026 | Display names are escaped but homoglyph/confusable or Unicode-normalisation issues are not flagged. | Visually deceptive names | BQ008 (M3) |
| KL-027 | M2 is **not yet verified on CI**: archive tests ran only on Windows / CPython 3.11.0. M1 is verified on the full OS x Python 3.11-3.14 matrix; M2 has not been pushed. | Cross-platform M2 behaviour unproven | CI after authorized push |
| KL-028 | Prepended data (self-extracting archives), trailing data after the end record, split/multi-disk archives and archives whose central directory offset is not exact are reported as invalid (BQ108) rather than parsed. | Some unusual but legitimate files flagged | Document; consider tolerant mode |
| KL-029 | Only STORED and DEFLATE are decompressed. BZIP2, LZMA, Deflate64, Zstandard etc. are reported as unverified; their CRCs are not checked. AES-encrypted and legacy-encrypted entries are not verified. | Unverified content | Deliberate (memory behaviour) |
| KL-030 | Nested archives are detected (extension and leading magic bytes) but never opened; their contents are not scanned. | Hidden content in nested archives | Deliberate; recursive scan would need depth/size budgets |
| KL-031 | CPU time is bounded only indirectly by size limits (default up to 2 GiB of inflation per archive). A 2 GiB inflation takes several seconds. | Slow scans on adversarial archives under default limits | R-09 wall-clock budget planned |
| KL-032 | R-09 (optional wall-clock budget) is not implemented. | See KL-031 | M6 |
| KL-033 | The default archive limits (10,000 entries, 16 MiB central directory, 1 GiB per entry, 2 GiB total, 100:1) are not user-configurable until M4; legitimate large products may need higher limits. | False BQ102 on large legitimate bundles | M4 config |
| KL-034 | Name decoding follows the UTF-8 flag, else CP437; the Info-ZIP Unicode path extra field is ignored. Unusual encodings may display oddly (escaped), never unsafely. | Cosmetic | Later |
| KL-035 | The streamed "per-entry bytes" cap is defence in depth: the declared-size pre-check and the actual>declared check stop reading first, so that branch is effectively unreachable. | None | Keep as is |
| KL-036 | Memory is measured with `tracemalloc` (Python allocations) only, not process RSS. Benchmarks are from one Windows machine. | Indicative only | Broader benchmarks in M6 |
| KL-037 | Archive paths are reported as stored (sanitised for display); the scanner does not judge whether a path would escape on a specific OS beyond the BQ100 rules. | - | - |
