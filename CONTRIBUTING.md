# Contributing

Thanks for helping. This project values safety and maintainability over speed.

## Ground rules

1. **No proprietary or private material.** Never add customer files, marketplace products,
   credentials, tokens or business assets to code, tests, fixtures, docs, issues or PRs.
   All fixtures must be synthetic and, for archives, generated at test time (no committed
   `.zip`/`.7z`/`.rar` files, especially no bomb or exploit samples).
2. **Scans stay read-only.** Any code path that writes must be explicit, opt-in, and follow the
   output-safety rules in [docs/threat-model.md](docs/threat-model.md).
3. **No network access** and no runtime dependencies without an ADR in
   [docs/dev/DECISION_LOG.md](docs/dev/DECISION_LOG.md).
4. **Archives are never extracted.** Inspect via streamed, size-capped reads only.
5. **Keep the registers current.** Update `docs/dev/DEVELOPMENT_REGISTER.md`, and the decision
   log / known-limitations register when relevant.

## Development setup

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
```

(On macOS/Linux use `.venv/bin/python`.)

## Quality gates (must pass before a PR)

```powershell
.venv\Scripts\ruff check .
.venv\Scripts\ruff format --check .
.venv\Scripts\mypy
.venv\Scripts\pytest --cov
```

Coverage floor is 90%. New behaviour needs tests, including failure and hostile-input cases.

## Commits and releases

Use clear, imperative commit messages. Releases and PyPI publishing are performed only by the
maintainer after explicit authorization; CI never publishes.
