# Known limitations register

| ID | Limitation | Impact | Plan |
|---|---|---|---|
| KL-001 | M0 has no scanner; `bookish-qa` only supports `--version`/`--help`. | None yet usable | M1 |
| KL-002 | CI workflow has never run on GitHub (requires a push, not authorized). Only local equivalents were run. | Workflow syntax/matrix errors possible | Verify after authorized push |
| KL-003 | Actions pinned by major tag, not commit SHA. Action versions not independently verified as latest. | Supply-chain hardening incomplete | Pin SHAs before v0.1.0 |
| KL-004 | Local verification used Python 3.11.0 on Windows only. 3.12–3.14, macOS and Linux are untested locally. | Cross-platform claims unproven | CI matrix after push |
| KL-005 | PyPI name availability is a point-in-time check; nothing is reserved. | Name could be taken | Re-check before publishing |
| KL-006 | `SECURITY.md` relies on GitHub private vulnerability reporting, which only the maintainer can enable. | No private channel until enabled | Maintainer action |
| KL-007 | Competitive analysis covers six tools from primary docs; others are unreviewed. Behaviour was read, not executed. | Gaps possible | Revisit before public positioning |
| KL-008 | Design-only: threat-model requirements R-01..R-09 / O-01..O-07 are not yet implemented or tested. | Safety unproven until M2/M4 | M2, M4 |
| KL-009 | Python floor 3.11 excludes older distro Pythons. | Narrower audience | Accepted (ADR-001) |
| KL-010 | TOCTOU between inventory and read cannot be fully eliminated for directory scans. | Mitigated, not eliminated | Document in M1 |
| KL-011 | No global git identity on this machine. A repository-local identity (`tigerbeef` + GitHub noreply email, user-approved) is used. | Commits made elsewhere need their own identity | Resolved for this clone |
| KL-012 | Hygiene test is pattern-based and is not a secrets scanner. | Secrets could slip through | Consider gitleaks in CI later |
| KL-013 | `.gitattributes` forces LF; verified that existing LICENSE/README content is unchanged. | — | — |
