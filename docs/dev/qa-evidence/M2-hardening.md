# QA evidence - M2 verification and hardening

Date: 2026-12-02. Local host: Windows 11, CPython 3.11.0. CI results are in the CI section at the end
(filled from the GitHub API after the push; nothing is claimed for platforms that did not run).

## Spec review of the custom ZIP parser (PKWARE APPNOTE 6.3.x)
| Area | Behaviour | Result |
|---|---|---|
| EOCD location | Searches back through the comment window for a record whose comment length is consistent | matches spec 4.3.16 |
| ZIP64 | Locator + record, 0xFFFFFFFF/0xFFFF sentinels resolved from the extra field (4.5.3) | tested vs zipfile |
| Data descriptors (flag bit 3) | Sizes/CRC taken from the central directory, not the local header | tested vs zipfile streamed writer |
| Names | UTF-8 flag (bit 11) else CP437; Unicode path extra ignored (KL-034) | tested vs zipfile |
| Local vs central consistency | name, method, flags and sizes must agree; overlaps rejected | tested |
| Encryption | flags 0x1, 0x40, 0x2000 or method 99 -> encrypted, not verified | tested |
| Patched data (flag 0x20), version-needed > 6.3 | Found lenient in review; now reported as unsupported feature (BQ108), entry unverified | fixed + tested |
| Directory entries | Found lenient (CRC of an empty directory was not checked); now checked | fixed + tested |

## Differential tests (`tests/test_zip_differential.py`; stdlib `zipfile` in tests only)
17 tests: valid archives from `zipfile` (deflate, stored, mixed, unicode, empty, comment, 300 entries, data
descriptors, ZIP64 local extras, our ZIP64 layout read back by `zipfile`), CP437/UTF-8 name parity,
unsupported methods reported as unverified, Unix special entries, every truncation of a valid archive, and 500
seeded byte mutations. Property checked: we are never more lenient than `zipfile` (except flag-0x20/version
entries that carry no content) and where we are stricter the rule is one of BQ102/BQ104/BQ108. No unexplained
disagreement remained.

## Complete vs incomplete inspection
`ScanResult.incomplete_reasons` / `complete`. The text report prints `Inspection: INCOMPLETE` plus reasons for:
encrypted entries, unsupported methods/features, damaged structure, any limit or budget hit (including time),
entries not streamed, special entries, nested archives not opened. `--require-complete` makes an incomplete
scan fail (exit 1) even when no finding reaches `--fail-on`. Tests: `tests/test_completeness.py`, CLI tests.

## Time budget
`ZipLimits.max_seconds` (default 60.0, `None` disables). Checked between chunks and entries with an injectable
monotonic clock; exhaustion -> BQ102 + incomplete. Tests use a fake clock (deterministic). Limit: the check is
cooperative; one 64 KiB inflate step or a blocking read on a stalled filesystem is not interrupted (KL-032).

## Process-level memory (`benchmarks/bench_process_memory.py`, fresh child per case, Windows PeakWorkingSetSize)
| Case | Archive | Streamed | Time | Peak RSS (+delta) | Outcome |
|---|---|---|---|---|---|
| 10,000 entries | 1.07 MB | 0.1 MB | 0.46 s | 27.3 MB (+9.8) | clean |
| 500 MB STORED random | 500 MB | 500 MB | 0.48 s | 18.0 MB (+0.2) | clean |
| 800 MB zeros, default limits | 0.78 MB | 77.8 MB | 0.19 s | 18.2 MB (+0.7) | BQ101 abort |
| 800 MB zeros, limits off | 0.78 MB | 800 MB | 1.72 s | 18.3 MB (+0.6) | clean |
| header lies (10 B) over 800 MB | 0.78 MB | 0.1 MB | 0.02 s | 18.1 MB (+0.4) | BQ104 |
| 2 x 900 MB zeros, default total 2 GiB | 1.75 MB | 1.8 GB | 3.66 s | 18.5 MB (+0.8) | clean |

Process memory stays flat regardless of inflated size. `tracemalloc` (Python allocations only; earlier
benchmark: 8.96 MB peak for 10k entries) is a different quantity from process RSS (interpreter baseline ~18 MB
plus allocator overhead). One Windows machine; the POSIX `ru_maxrss` branch of the script was not run locally.

## Ratio threshold review (DEFLATE level 9, measured here)
Repetitive lorem text 287:1, repetitive markup 406:1, zero/blank padding 1028:1, JSON 9:1, CSV 3.4:1,
random 1:1. DEFLATE cannot exceed about 1032:1. The default limit (100:1, only for entries over 1 MiB) will
therefore flag legitimate highly repetitive or zero-padded files (KL-038); ordinary text, JSON, CSV, images and
PDFs stay far below. The check depends only on stored sizes and streamed bytes (deterministic) and aborts
early, so it also bounds CPU. Unchanged: lowering adds false positives, raising weakens bomb detection.
Configuration arrives in M4.

## KL-015 (filesystem containment)
`safefs.open_contained` / `sha256_contained`: POSIX descriptor-relative traversal with O_NOFOLLOW; Windows
handle verification (reparse/dir attributes + exact final-path match). Unsupported platforms raise
`ContainmentUnavailableError`; there is no fallback (tripwire: safefs has no builtin `open`). Tested locally on
Windows (symlink, junction, injected redirection, descriptor-leak loop). The POSIX swap-race test runs only on
CI. Directory enumeration remains path-based (KL-015 open for that part). Nothing reads file contents yet; M3
hashing must use `sha256_contained`.

## Security issues found and resolved
1. Flag 0x20 / version-needed > 63 entries were treated as verifiable -> BQ108 + incomplete.
2. Empty directory entries with non-zero CRC passed -> now corrupt.
3. Encryption flags 0x40/0x2000 not recognised -> now encrypted.
4. Unverified content could yield a clean-looking result -> completeness model.
5. No CPU bound -> time budget.
6. Total-byte cap not enforced inside the current entry (found by mutation check) -> enforced and tested.
7. Unsorted `rglob` in a tripwire test failed on macOS CI -> fixed.

## Mutation check (`benchmarks/mutation_check.py`)
22 mutants of archive-safety controls (limit comparisons, ratio, CRC, overlap, encryption, special entries,
time budget, caps): 22/22 killed locally. safefs POSIX mutants cannot run on Windows. Targeted mutation testing,
not a general mutation score.

## Local gates
ruff, ruff format, mypy --strict clean; 288 passed, 6 skipped (platform-specific).

## CI (GitHub Actions, authorized push of `m2/zip-source` only)
Matrix: ubuntu/windows/macos x Python 3.11-3.14 (12 test jobs) + lint/type-check + build.

| Commit | Run | Result |
|---|---|---|
| 8450177 (M2) / 6d54728 | earlier run | macOS jobs failed (unsorted rglob in a tripwire test); fixed |
| 76f81a1 | https://github.com/tigerbeef/bookish-developer-toolkit/actions/runs/46815833481 | **failure**: mypy on Linux (`safefs._final_path` is Windows-only) and the POSIX skip policy rejected the new Windows-only skips. POSIX tests themselves: 286 passed, 8 skipped. |
| 2f5cd33 | https://github.com/tigerbeef/bookish-developer-toolkit/actions/runs/46816156836 | **success**: all 14 jobs |

Verified counts at 2f5cd33 (from CI annotations, POSIX jobs): ubuntu 3.11/3.12/3.13/3.14 and macOS
3.11/3.12/3.13/3.14 each **286 passed, 8 skipped**; the 8 skips are exactly the Windows-only tests
(1 junction in test_directory_source, 5 Windows path syntax + 1 junction + 1 handle verification in test_safefs);
the CI step fails on any other skip. Windows jobs passed; their counts are not annotated (local Windows run:
288 passed, 6 skipped). First POSIX execution of `safefs` code and the POSIX swap-race test: passed.
Defects found by CI and fixed: mypy platform-specific attribute in a test; skip-policy too narrow.
Note: committing this section triggers one more run on the docs-only commit.
