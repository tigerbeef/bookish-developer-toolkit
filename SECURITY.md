# Security Policy

Bookish QA inspects untrusted files and archives, so security reports are taken seriously.

## Supported versions

Pre-alpha: only the `main` branch is supported.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private vulnerability
reporting ("Security" tab → "Report a vulnerability") on this repository.

> Maintainer to-do: enable *Private vulnerability reporting* in the repository settings
> (tracked as KL-006 in `docs/dev/KNOWN_LIMITATIONS.md`).

Include a minimal synthetic reproduction. Never attach proprietary or private files.

## Scope

In scope: unsafe archive handling (path traversal, resource exhaustion), writes outside the
documented output rules, symlink traversal, and any network activity. See
[docs/threat-model.md](docs/threat-model.md).
