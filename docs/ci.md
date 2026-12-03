# Using Bookish QA in CI

Bookish QA is a good fit for a "gate before release" job: it is read-only, needs no network and no
secrets, and its exit code and reports are the same on every platform.

## GitHub Actions

[`examples/github-actions/bookish-qa.yml`](../examples/github-actions/bookish-qa.yml) is a complete
workflow. Copy it to `.github/workflows/bookish-qa.yml` in your repository and set `PRODUCT_DIR` to
the folder you ship.

What it does:

1. Checks out the repository without persisting credentials, and sets up Python.
2. Installs a **pinned** version of Bookish QA (`bookish-qa==0.1.0`; change it deliberately).
3. Scans `PRODUCT_DIR` with `--require-complete`, writing a Markdown and a JSON report to a fresh
   folder under `RUNNER_TEMP` (outside the scanned folder, because `--output` refuses to write
   inside what it scans, and it never overwrites).
4. Appends the Markdown report to the job summary, keeps both reports as a build artifact, and then
   fails the job if the scan failed (exit code 1) or could not run (2 or 3).

Design choices you may want to change:

- **Requirements and thresholds** belong in a configuration file kept in your repository (see
  [`examples/bookish-qa.toml`](../examples/bookish-qa.toml)) and passed with `--config`. The file is
  only read when you name it, so a product cannot change how it is judged.
- **`--require-complete`** makes "we could not verify part of this" a failure. Leave it out if you
  would rather only fail on findings; the report still says INCOMPLETE.
- **Scanning a ZIP** instead of a folder works the same way: `bookish-qa scan dist/bundle.zip ...`.
- **Verifying a release against a manifest:** generate `manifest.json` when you build the release,
  keep it **outside** the folder you scan (or inside; it is then exempt from BQ203), and pass
  `--manifest manifest.json` in the later job.

## Reading the result in a script

```bash
bookish-qa scan product --format json --output report.json
echo $?                      # 0 pass, 1 findings/incomplete, 2 usage/config, 3 input/output problem
python -c "import json; r = json.load(open('report.json')); print(r['summary'], r['result'])"
```

The JSON schema is printed by `bookish-qa schema` and documented in [reports.md](reports.md). Treat
every string in a report as untrusted text (file names come from the product).

## Security notes for CI

- The example workflow needs only `contents: read` and uses no secrets.
- Its actions are pinned to full commit SHAs; keep them current with Dependabot
  (`package-ecosystem: github-actions`).
- Do not run Bookish QA from `pull_request_target` on code you do not trust; it is built to inspect
  untrusted *files*, but that workflow trigger is risky for unrelated reasons.
- Reports contain scan-root-relative file names, never absolute paths or file contents, but file
  names themselves can be sensitive in private repositories: decide where artifacts are visible.
