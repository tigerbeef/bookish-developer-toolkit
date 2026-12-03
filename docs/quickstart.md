# Quickstart

This tutorial takes you from installation to a verified release in about fifteen minutes. Every output
shown below was produced by the real program on the example bundles in this repository. Commands are
shown for a Unix-style shell; on Windows PowerShell use the same commands (paths may use `\`).

## 1. Install

See [installation.md](installation.md). In short, from a clone of the repository:

```bash
python -m venv .venv
.venv/bin/python -m pip install .          # Windows: .venv\Scripts\python -m pip install .
.venv/bin/bookish-qa --version             # prints: bookish-qa 0.1.0
```

(Activate the environment, or use the full path to `bookish-qa`, as shown.)

## 2. Scan a clean folder

`examples/clean-bundle/` is a small, made-up product. Scan it with the example configuration:

```bash
bookish-qa scan examples/clean-bundle --config examples/bookish-qa.toml
```

```text
Bookish QA 0.1.0
Target: clean-bundle (directory)
Inspected: 4 files, 2 directories, 0 links, 0 other
Inspection: complete
Rules disabled by configuration: BQ002

No findings.

Summary: 0 errors, 0 warnings, 0 info. Result: PASS (fail-on: warning, require-complete)
```

How to read it: the first lines say *what* was scanned and *how completely*. "Inspection: complete"
means everything could be checked; if it says INCOMPLETE the reasons follow and a pass is **not** a full
validation (see [troubleshooting](troubleshooting.md)). The last line is the verdict, and the exit code
matches it (`0` = pass).

## 3. Scan a folder with problems

`examples/make_flawed_bundle.py` creates a deliberately flawed bundle (and a flawed ZIP). Everything in it
is synthetic; the `.env` file holds a harmless placeholder.

```bash
python examples/make_flawed_bundle.py flawed --zip flawed.zip
bookish-qa scan flawed
```

```text
Bookish QA 0.1.0
Target: flawed (directory)
Inspected: 6 files, 2 directories, 0 links, 0 other
Inspection: complete

ERROR    BQ004  .env
         Possibly sensitive file (matched ".env"). Contents were not read.
         Hint: Remove it from the release; it may contain credentials or keys.
WARNING  BQ001  docs/empty-notes.txt
         Empty file (0 bytes).
         Hint: Add the intended content or remove the file from the release.
WARNING  BQ004  Thumbs.db
         Forbidden junk (matched "Thumbs.db").
         Hint: Remove operating-system, editor and version-control artefacts before release.
WARNING  BQ005  docs/guide.md
         Identical content to "docs/guide-copy.md" (SHA-256 88077db3ebd7...).
         Hint: Keep one copy unless the duplicate is intentional.
INFO     BQ002  docs/old-drafts
         Empty directory.
         Hint: Remove it, or add content if it is meant to ship.

Summary: 1 error, 3 warnings, 1 info. Result: FAIL (fail-on: error)
```

Each finding has a **severity**, a stable **rule ID** (look it up in [rules.md](rules.md)), the
**path** relative to the scanned folder, a message and a hint. Findings are sorted by severity, then
rule, then path. The exit code is `1` because there is an error. By default only errors fail a scan;
use `--fail-on warning` to be stricter, or `--fail-on never` to always exit `0`.

Notice that the scanner **never read the contents** of `.env`: it judged the file by its name only.

## 4. Scan a ZIP file

```bash
bookish-qa scan flawed.zip
```

```text
ERROR    BQ100  ../outside.txt
         Unsafe entry name: parent-directory segment.
         Hint: Rebuild the archive with relative, forward-slash paths that stay inside the folder.
ERROR    BQ105  docs/guide.md
         Duplicate entry name (appears 2 times); extraction order decides which one wins.
         Hint: Keep a single entry per name.
WARNING  BQ008  CON.txt
         Not portable: reserved Windows device name.
         Hint: Rename it to a portable name before distributing.
```

(Header and summary lines omitted.) The archive was **not extracted**: Bookish QA reads it in memory
under strict limits, so an unsafe entry name like `../outside.txt` is reported rather than followed.

## 5. Require files and set limits

By default Bookish QA does not know what *your* product must contain. Tell it:

```bash
bookish-qa scan flawed --require README.md --require "LICENSE*" --allow "*.md" --allow "docs/**" --max-file-size 10M
```

This adds, for example:

```text
ERROR    BQ003  (scan)
         Required file missing: nothing matches "LICENSE*".
         Hint: Add the file or fix the --require pattern (matched against the whole path).
WARNING  BQ006  .env
         File is not covered by any allowed pattern.
         Hint: Remove it or extend the --allow patterns.
```

`--require` (BQ003) lists files that must exist; `--allow` (BQ006) restricts what may ship;
`--max-file-size` (BQ007) flags large files. Patterns match the whole relative path: `*` does not cross
`/`, `**` does. Quote patterns so your shell does not expand them.

For a repeatable setup, put your policy in a configuration file and name it explicitly
(it is never discovered automatically): see [`examples/bookish-qa.toml`](../examples/bookish-qa.toml) and
[configuration.md](configuration.md). You can also change a rule's severity or switch it off there.

## 6. Write a report

```bash
bookish-qa scan flawed --format markdown --output report.md
bookish-qa scan flawed --format json --output report.json
```

```text
Wrote json report to report.json (result: FAIL)
```

`--output` writes a **new** file and refuses to overwrite: running the same command again prints
`bookish-qa: error: refused: the output path already exists (nothing is overwritten)` and exits `3`. It
also refuses to write inside the folder being scanned. The Markdown report is safe to paste into an issue
or pull request (file names are shown as inert code), and the JSON report has a published, versioned
schema (`bookish-qa schema`). See [reports.md](reports.md).

## 7. Verify a release with a manifest

A manifest records every file's size and SHA-256 so you can later prove a delivered copy matches
what you released:

```bash
cp -r examples/clean-bundle product
bookish-qa manifest generate product --output manifest.json
bookish-qa scan product --manifest manifest.json
```

```text
Wrote manifest with 4 files to manifest.json
...
Manifest: loaded (4 files declared)

No findings.

Summary: 0 errors, 0 warnings, 0 info. Result: PASS (fail-on: error)
```

Now change a file, add one and delete one, and scan again:

```text
ERROR    BQ202  LICENSE.txt
         Declared in the manifest but not present as a file.
ERROR    BQ205  docs/guide.md
         Size is 158 bytes; the manifest declares 149.
WARNING  BQ203  notes.txt
         File is not declared in the manifest.

Summary: 2 errors, 1 warning, 0 info. Result: FAIL (fail-on: warning)
```

Keep the manifest **outside** the folder you ship (or inside; it is then exempt from BQ203), and keep a
copy somewhere you trust: a manifest only protects you if an attacker cannot also change it. Details in
[manifest.md](manifest.md).

## 8. Use it in CI

[`examples/github-actions/bookish-qa.yml`](../examples/github-actions/bookish-qa.yml) is a complete GitHub
Actions job; see [ci.md](ci.md). The essential command is:

```bash
bookish-qa scan product --require-complete --format json --output report.json
```

It exits `0` only if the scan passed **and** everything could be verified.

## Where next

- [rules.md](rules.md): every rule, what it means, how to fix it.
- [cli.md](cli.md): every option and exit code.
- [troubleshooting.md](troubleshooting.md): messages, INCOMPLETE scans, false positives.
- [dev/KNOWN_LIMITATIONS.md](dev/KNOWN_LIMITATIONS.md): what Bookish QA does *not* do.
