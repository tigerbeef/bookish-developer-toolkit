# Release checklist: v0.1.0

Every step marked **(maintainer)** changes something outside this machine and needs the maintainer's
explicit decision. None has been done.

## 1. Before anything is published

- [ ] Review the M6 branch (`m6/release-readiness`) and the Phase 1 completion report.
- [ ] **(maintainer)** Push the branch; wait for CI. All jobs must pass, including the new `installed`
      matrix (KL-070) and the build job's `release_check.py` step. Fix any CI-only failure first.
- [ ] **(maintainer)** Merge to `main` (pull request recommended); wait for CI on `main`.
- [ ] **(maintainer)** Enable GitHub private vulnerability reporting (KL-006) so `SECURITY.md` is true.
- [ ] Confirm the CI run for the exact commit to be tagged shows **all 20 jobs green**, including the six
      `installed` jobs (M6: run 47030058359 on 5b6705a passed 20/20; the final M6 commit's run is in the
      completion report). Any script that writes `--output` must use resolved paths on macOS (KL-073).
- [ ] Re-check the PyPI name: `https://pypi.org/pypi/bookish-qa/json` must return 404 (it did on
      2026-12-02; a 404 is not a reservation).
- [ ] Confirm the version in `src/bookish_qa/__init__.py` is `0.1.0` and `CHANGELOG.md` has the date.

## 2. Build and verify locally

```bash
python -m build
python -m twine check --strict dist/*
python benchmarks/release_check.py --dist dist
sha256sum dist/*          # record the checksums in the GitHub release text
```

- [ ] Wheel contains `bookish_qa/` and metadata only (no tests, docs, benchmarks or secrets).
- [ ] sdist contains the intended files only.
- [ ] Clean-environment install runs `bookish-qa --version` and a scan with no dev dependencies.
- [ ] `release_check.py` reports all checks passed.

## 3. Publish (all **(maintainer)**)

- [ ] Configure PyPI trusted publishing (preferred): create the GitHub environment `pypi` (required
      reviewer: the maintainer) and a PyPI publisher for owner `tigerbeef`, repository
      `bookish-developer-toolkit`, workflow `release.yml`, environment `pypi` (a *pending* publisher
      creates the project on first publish). The workflow `.github/workflows/release.yml` builds, checks and
      publishes when a `v*` tag is pushed. Never put a token in the repository or in workflow logs.
- [ ] Create the tag `v0.1.0` on the CI-verified commit: `git tag -s v0.1.0` (signed if a key exists).
- [ ] Upload with `twine upload dist/*` (or the trusted-publishing workflow). Upload once: PyPI never
      allows the same version to be re-uploaded.
- [ ] Create the GitHub Release from `GITHUB_RELEASE_0.1.0.md`; attach the wheel and sdist.
- [ ] In a fresh virtual environment: `pip install bookish-qa==0.1.0`, run `bookish-qa --version`
      and scan `examples/clean-bundle`.

## 4. Rollback

- A published PyPI version cannot be replaced or deleted without breaking installs. **Yank** it
  (PyPI project page, "Manage", "Yank") so new installs skip it; existing pins still work.
- Fix forward: bump to `0.1.1`, add a changelog entry that names the defect, and repeat section 2-3.
- If the problem is only in the GitHub Release text, edit the release. If the tag is wrong and nothing
  has been uploaded, delete the tag and recreate it; if anything was uploaded, do not move the tag:
  release a new version.
- If a secret was ever exposed: revoke it at the provider first, then clean up.

## 5. Maintenance after release

- Triage issues weekly. Label: `bug`, `rule-request`, `false-positive`, `docs`, `security` (security
  reports go through `SECURITY.md`, not public issues).
- Every new rule needs: an ID that is never reused, a test, a catalogue entry in `docs/rules.md`, a
  changelog line, and a decision-log entry if it changes behaviour (drift tests enforce the first three).
- Keep GitHub Actions pinned to full SHAs; update them deliberately, one at a time, via reviewed pull
  requests. Check Python release notes yearly and add new versions to the CI matrix.
- Re-run `benchmarks/mutation_check.py` and `benchmarks/audit_fuzz.py` when security-relevant code
  changes.
- Patch releases (`0.1.x`) for defects; minor releases (`0.x.0`) for features. Document incompatible
  changes in the changelog while the project is 0.x.
