# Installation

Bookish QA needs **Python 3.11 or newer** and nothing else: it has no runtime dependencies. It runs on
Windows, macOS and Linux. CI tests Python 3.11, 3.12, 3.13 and 3.14 on all three.

Check your Python first:

```bash
python --version        # 3.11 or newer; on some systems the command is python3
```

## Recommended: a virtual environment

A virtual environment keeps the tool and its (zero) dependencies separate from your system Python.

```powershell
# Windows (PowerShell)
python -m venv .venv
.venv\Scripts\python -m pip install --upgrade pip
.venv\Scripts\python -m pip install bookish-qa
.venv\Scripts\bookish-qa --version
```

```bash
# macOS / Linux
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install bookish-qa
.venv/bin/bookish-qa --version
```

> **Release status.** Until version 0.1.0 is published on PyPI, `pip install bookish-qa` will not
> find it. Use one of the two options below instead.

## Install from a built wheel

A wheel (`bookish_qa-0.1.0-py3-none-any.whl`) is produced by `python -m build` in a clone of the
repository, and is attached to the GitHub release once there is one.

```bash
python -m pip install path/to/bookish_qa-0.1.0-py3-none-any.whl
```

## Install from source

```bash
git clone https://github.com/tigerbeef/bookish-developer-toolkit.git
cd bookish-developer-toolkit
python -m pip install .
```

For development (editable install with the test and lint tools):

```bash
python -m pip install -e ".[dev]"
```

## Verify the installation

```bash
bookish-qa --version
bookish-qa schema | head -5        # prints the JSON report schema
python -m bookish_qa --version     # the same program, started as a module
```

If `bookish-qa` is "not found", the scripts directory of your environment is not on `PATH`. Either
activate the virtual environment, call it by its full path (`.venv/bin/bookish-qa`), or use
`python -m bookish_qa`.

## Upgrade and uninstall

```bash
python -m pip install --upgrade bookish-qa
python -m pip uninstall bookish-qa
```

Bookish QA stores nothing outside the files you tell it to write: it creates no configuration
directory, cache or log, and it never reads a configuration file you did not name with `--config`.

## Platform notes

- **Windows:** file names such as `CON`, `NUL` or names ending in a dot or space are valid on other
  systems but not on Windows; Bookish QA reports them (BQ008). Long paths are measured against the
  260-character limit that many tools still apply.
- **macOS:** `--output` refuses a destination reached through a symbolic link, and `/tmp` is one on
  macOS. Use the real path (for example `/private/tmp/...` or a folder in your home directory)
  (limitation KL-055).
- **Linux:** the output-safety code needs a filesystem that supports hard links; otherwise `--output`
  is refused rather than risk overwriting a file (KL-056).
- **Python 3.14:** supported and tested in CI.
