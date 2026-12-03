"""Supply-chain invariants for every GitHub Actions workflow in the repository (release prep)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

WORKFLOWS = sorted((Path(__file__).resolve().parents[1] / ".github" / "workflows").glob("*.yml"))


def test_workflows_exist() -> None:
    names = {p.name for p in WORKFLOWS}
    assert {"ci.yml", "release.yml"} <= names


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_every_action_is_pinned_to_a_full_commit_sha(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    uses = re.findall(r"^\s*-?\s*uses:\s*(\S+)", text, re.M)
    assert uses
    for ref in uses:
        assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", ref), f"{path.name}: not pinned: {ref}"


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_no_dangerous_triggers_or_secrets(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert "pull_request_target" not in text
    assert "${{ secrets." not in text


def test_only_the_release_publish_job_can_mint_an_oidc_token() -> None:
    release = (WORKFLOWS[0].parent / "release.yml").read_text(encoding="utf-8")
    assert re.search(r"^permissions: \{\}\s*$", release, re.M)  # nothing by default
    assert release.count("id-token: write") == 1
    publish = release.split("  publish:", 1)[1]
    assert "id-token: write" in publish
    assert "environment:" in publish and "name: pypi" in publish
    assert "needs: build" in publish
    assert 'tags: ["v*"]' in release
    ci = (WORKFLOWS[0].parent / "ci.yml").read_text(encoding="utf-8")
    assert "id-token" not in ci
    assert "gh-action-pypi-publish" not in ci
    assert "twine upload" not in ci
