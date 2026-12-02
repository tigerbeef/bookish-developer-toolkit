# Pre-publication audit (before first push)

Date: 2026-12-01. Scope: all commits on all local refs (`m0/scaffold`, `m1/directory-scanner`, `main`).

| Check | Method | Result |
|---|---|---|
| Authors/committers | `git log --all --format=...` | All new commits: `tigerbeef <116356591+tigerbeef@users.noreply.github.com>`. The original commit is unchanged (committer GitHub). |
| Original history | `git log` | `02b5a44 Initial commit` is the root; history is linear; LICENSE unmodified. |
| Dedicated secrets scanner | detect-secrets 1.5.0, `--all-files` over every tracked file | 0 findings |
| History pattern scan | regex for AWS keys, PEM headers, GitHub/Slack tokens, `api_key=` over every commit diff | Only hit: the tripwire test's own regex (string-concatenated PEM header). No secrets. |
| Personal data / local paths | `git grep` over all revisions for the local user name, email address, Windows user-profile and `/Users/` paths | 0 matches |
| Proprietary assets | search for marketplace product terms | Only the independence statements in README and ADR-006 |
| Tracked files | `git ls-files` | No virtualenv, `dist`, caches, coverage data or env files |
| GitHub Actions | manual review | `contents: read`, `persist-credentials: false`, no secrets, no `pull_request_target`, no publish step. Actions pinned to full SHAs (checkout v6.1.0 `d23441a4...`, setup-python v6.3.0 `ece7cb06...`), resolved with `git ls-remote` against the upstream repositories. The push trigger now includes `m*/**` branches so CI runs without a PR. |
| Windows reparse points | code review + unit test | Name-surrogate reparse points are never followed. Files with other reparse/offline/recall attributes (cloud placeholders) are no longer opened at all, to avoid downloads. Tested with simulated attributes only. |
| KL-015 traversal race | review | Documented as best-effort containment; no complete-containment claim. |

Limits: detect-secrets is pattern/entropy based and cannot prove the absence of every secret.
Dependabot keeps the pinned SHAs current.
