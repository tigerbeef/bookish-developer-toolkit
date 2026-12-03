# Reports (M5)

`bookish-qa scan` produces one report per run, in one of three formats chosen with `--format`:

| Format | Audience | Notes |
|---|---|---|
| `text` (default) | terminals | Unchanged from M1-M4. Control and escape characters are shown as visible escapes. |
| `json` | tools, CI | Versioned schema ([`report-v1.schema.json`](../src/bookish_qa/reporting/report-v1.schema.json), also printed by `bookish-qa schema`). Deterministic. ASCII only. |
| `markdown` | people, issues, pull requests | Every untrusted string is an inert code span. |

All three are rendered from the same scan result and use the same ordering, counts and verdict. The
exit code is **independent of the format** and of whether `--output` is used.

```powershell
bookish-qa scan .\product --format json                       # JSON on stdout, nothing else
bookish-qa scan .\product --format markdown --output report.md
bookish-qa scan .\bundle.zip --format json --output report.json --require-complete
bookish-qa schema > report-v1.schema.json                     # the schema (a shell redirect, not tool output)
```

## `--output FILE`

Writes the report to a **new** file instead of standard output; standard output then carries a single
confirmation line (`Wrote json report to report.json (result: FAIL)`). The same safe writer as
`manifest generate` is used (see [threat-model.md](threat-model.md) section 2): the file must not
exist (nothing is overwritten and there is no `--force`), must not be inside the scanned directory or
be the scanned archive, its directory must already exist and is never created or reached through a
link, and a temporary file plus a non-replacing publish guarantee that no partial report is ever left
under the final name. A refusal exits with code 3 and writes nothing. The scan itself is read-only in
every case.

## JSON report, schema version 1

Top-level keys (all always present): `schema` (`"bookish-qa-report"`), `schema_version` (`1`),
`tool`, `target`, `inspection`, `inventory`, `manifest`, `disabled_rules`, `findings`, `summary`,
`result`. The schema is closed (`additionalProperties: false` everywhere), so a consumer can reject
documents it does not understand.

| Key | Meaning |
|---|---|
| `target` | `name` (the base name only, never a path) and `kind` (`directory` or `zip`) |
| `inspection` | `complete` (boolean) and `incomplete_reasons` (strings). **`false` means parts of the input were not verified**; a passing result is then not a full validation |
| `inventory` | counts of `files`, `directories`, `links`, `other` |
| `manifest` | `null` when none was requested, else `status` (`loaded`, `missing`, `invalid`) and `declared_files` (integer or `null`) |
| `disabled_rules` | rule IDs switched off by configuration (sorted) |
| `findings` | ordered by severity (error, warning, info), then `rule_id`, `path`, `message`; each has `rule_id`, `severity`, `path` (scan-root-relative, `null` for scan-level findings), `message`, `hint` (string or `null`) |
| `summary` | `errors`, `warnings`, `info`, `total` and `by_rule` (rule ID to count) |
| `result` | `fail_on` (`error`, `warning`, `info`, `never`), `require_complete`, `passed` and `exit_code` (`0` or `1`; the report exists only for a finished scan, so exit codes 2 and 3 never appear in it) |

Determinism: sorted keys, two-space indent, LF newlines, a trailing newline, no timestamps and no
host-dependent values. The same scan produces byte-identical output on every supported platform.
Every non-ASCII character, bidirectional control and lone surrogate is written as a `\uXXXX` escape,
so the document is pure ASCII and cannot smuggle terminal control sequences.

Versioning: `schema_version` changes only for incompatible changes (removed or renamed keys, changed
meaning). Adding an optional key is not planned without a new version because the schema is closed.

A clean scan:

```json
{
  "disabled_rules": [],
  "findings": [],
  "inspection": { "complete": true, "incomplete_reasons": [] },
  "inventory": { "directories": 1, "files": 1, "links": 0, "other": 0 },
  "manifest": null,
  "result": { "exit_code": 0, "fail_on": "error", "passed": true, "require_complete": false },
  "schema": "bookish-qa-report",
  "schema_version": 1,
  "summary": { "by_rule": {}, "errors": 0, "info": 0, "total": 0, "warnings": 0 },
  "target": { "kind": "directory", "name": "product" },
  "tool": { "name": "bookish-qa", "version": "0.1.0.dev0" }
}
```

(The real output is indented one key per line; it is compacted here. The files in `tests/golden/` are
the exact, byte-for-byte expected outputs.)

## Markdown report

```markdown
# Bookish QA report

- **Result:** FAIL (fail-on `warning`, require-complete)
- **Target:** `product` (directory)
- **Tool:** bookish-qa 0.1.0.dev0, report schema bookish-qa-report v1
- **Inspection:** **INCOMPLETE** - not everything could be verified
  - `2 files could not be hashed, so hash-based checks are partial`

## Summary

| Errors | Warnings | Info | Total |
|---:|---:|---:|---:|
| 3 | 1 | 1 | 5 |

## Findings

### Error (3)

- **BQ004** `x/.env\x1b[31m\x0a# Injected‮`
  - `Sensitive file name '.env\x1b[31m' (contents were not read).\x0a# Injected`
  - Hint: `Remove it from the release.`
```

The example shows a hostile file name (an escape sequence, a newline followed by a fake heading and a
right-to-left override): it is rendered as visible escapes inside a code span, so it cannot add
structure, links or images to the report.

### Why code spans

A file name is attacker-controlled. Escaping individual Markdown characters with backslashes is
fragile (autolinks, HTML, reference definitions, renderer differences). Instead every name, path,
message, hint and reason is (1) passed through `sanitize()`, which turns control characters, escape
sequences, bidirectional controls, unassigned characters and lone surrogates into visible escapes
(so no newline can start new Markdown structure), and (2) placed in a code span whose backtick fence
is longer than any backtick run in the text. Nothing inside a code span is interpreted as Markdown or
HTML. Tables contain only numbers produced by the tool. A property test parses the output with an
independent CommonMark code-span reader and checks that the text round-trips exactly.

## What reports never contain

Absolute local paths (only scan-root-relative paths and the target's base name), the locations of the
configuration or manifest files, credentials, or file contents (the scanner never reads sensitive
files for BQ004, and reports contain only tool-generated messages and names). Messages are produced
by the rules from names, sizes and counts; they never quote file content. The one derived value is the
first 12 hex digits of the expected and actual SHA-256 in a BQ204 message.

## Consuming reports safely

Treat every string in a report as untrusted data: do not execute it, do not insert it unescaped into
HTML, and do not paste it into a shell. The JSON escapes make it safe to print, but a file name can
still be misleading text (for example look-alike characters; see KL-026).
