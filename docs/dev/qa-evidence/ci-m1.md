# CI evidence - M1 (GitHub Actions)

Repository: https://github.com/tigerbeef/bookish-developer-toolkit - branches `m0/scaffold`, `m1/directory-scanner`
(pushed with explicit authorization; nothing merged to `main`, no PyPI, no release).

Final green run: https://github.com/tigerbeef/bookish-developer-toolkit/actions/runs/46809455788 (commit `828c50f`)

| OS | 3.11 | 3.12 | 3.13 | 3.14 |
|---|---|---|---|---|
| ubuntu-latest | pass | pass | pass | pass |
| windows-latest | pass | pass | pass | pass |
| macos-latest | pass | pass | pass | pass |

Also green: lint/type-check job and build/`twine check --strict` job.

## How skips were checked
Job logs are not readable without authentication, so the workflow reports the pytest summary as an
annotation. On POSIX runners any skipped test other than the Windows-junction test fails the job.
Annotation of the intermediate run (`e254f78`, ubuntu 3.11 and macOS 3.14): `134 passed, 1 skipped`
- the single skip being `Windows junctions only`. So the POSIX-only tests that were skipped on the
Windows development host (permission denied, control-character names) **did run and pass** on
Linux/macOS.

## Iterations (honest log)
1. First run (`6440dfc`): all 14 jobs green.
2. Added a strict POSIX skip check: first version had invalid YAML (workflow run with 0 jobs), then
   it flagged the expected Windows-only skip. Both fixed in `828c50f`.

Limits: Python 3.14 jobs use `allow-prereleases: true`. Windows/macOS runner images change over time.
