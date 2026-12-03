# Contributing

Thanks for helping. This project values safety, correctness and maintainability over speed.
By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Ground rules

1. **No proprietary or private material.** Never add customer files, marketplace products,
   credentials, tokens or business assets to code, tests, fixtures, docs, issues or PRs.
   All fixtures must be synthetic and, for archives, generated at test time (no committed
   `.zip`/`.7z`/`.rar` files, especially no bomb or exploit samples).
2. **Scans stay read-only.** Any code path that writes must be explicit, opt-in, and follow the
   output-safety rules in [docs/threat-model.md](docs/threat-model.md). `safeout.write_new_file` is
   the only writer; a test enforces that.
3. **No network access** and no runtime dependencies without an ADR in
   [docs/dev/DECISION_LOG.md](docs/dev/DECISION_LOG.md).
4. **Archives are never extracted.** Inspect via streamed, size-capped reads only.
5. **Be honest in docs and reports.** No claims of absolute security, completeness or uniqueness.
   Record new limitations in [docs/dev/KNOWN_LIMITATIONS.md](docs/dev/KNOWN_LIMITATIONS.md).
6. **Keep the registers current.** Update `docs/dev/DEVELOPMENT_REGISTER.md`, and the decision
   log / known-limitations register when relevant.

## Development setup

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
```

On macOS/Linux use `.venv/bin/python`. Python 3.11 or newer is required.

## Quality gates (must pass before a PR)

```powershell
.venv\Scripts\ruff check .
.venv\Scripts\ruff format --check .
.venv\Scripts\mypy
.venv\Scripts\pytest --cov
```

The coverage floor is 90 %. New behaviour needs tests, including failure and hostile-input cases.
CI runs the same gates on Linux, macOS and Windows with Python 3.11 to 3.14, then builds the wheel and
sdist and runs `twine check --strict`.

Useful extras:

- `python benchmarks/audit_fuzz.py 2000` mutates valid ZIPs, TOML and manifests and checks that only
  documented outcomes occur.
- `python benchmarks/mutation_check.py` weakens individual safety controls and checks that a test
  fails (it edits source files temporarily and restores them; do not run tests at the same time).

## Adding or changing a rule

1. Implement it as a **pure function** over the inventory in `src/bookish_qa/rules/` and register it
   in `rules/__init__.py` with a stable ID and a default severity. IDs are never reused.
2. Document it in [docs/rules.md](docs/rules.md) (heading with the default severity) and in the rule
   table in [docs/architecture.md](docs/architecture.md).
3. Add a scenario for it to `tests/test_rule_catalogue.py` (it must fire through the real scanner),
   plus focused unit tests for edge cases and hostile names.
4. If the rule can be configured, update [docs/configuration.md](docs/configuration.md) and the
   closed configuration schema.
5. Changing the JSON report shape requires a new `schema_version`
   (see [docs/reports.md](docs/reports.md)); the golden files in `tests/golden/` pin the output.

`tests/test_rule_catalogue.py` fails if the registry and the documentation disagree.

## Pull requests

- Keep a change focused, with a clear description of the behaviour and the risk.
- Use clear, imperative commit messages.
- Do not include generated archives, secrets or personal data. Use synthetic names.
- Security-sensitive changes (parsing, containment, output, reports) should explain how they were
  tested against hostile input.

## Releases

Releases and PyPI publishing are performed only by the maintainer after explicit authorization; CI
never publishes. The procedure is in [docs/release/RELEASE_CHECKLIST.md](docs/release/RELEASE_CHECKLIST.md).
