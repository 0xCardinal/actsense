"""Golden test: every finding for a fixed set of workflows and actions.

``golden/`` holds sample workflows (``*.yml``) and actions (``*action*.yml``,
with an optional ``.Dockerfile`` / ``.js`` beside them). Any change to what a
rule reports, messages, evidence and line numbers included, shows up as a diff
against ``golden/expected.json``. After an intended change, regenerate it with:

    UPDATE_GOLDEN=1 uv run pytest tests/github_actions/test_golden.py
"""
import json
import os
import re
from pathlib import Path

import pytest
import yaml

from github_client import GitHubClient
from rules.github_actions.checks import trufflehog_secret_detected
from security_auditor import SecurityAuditor

GOLDEN = Path(__file__).parent / "golden"
EXPECTED = GOLDEN / "expected.json"


class FakeClient:
    """Answers the API-backed checks deterministically: ghost/* is missing, oldorg/* archived."""
    parse_action_reference = GitHubClient.parse_action_reference

    async def get_repository_info(self, owner, repo):
        return None if owner == "ghost" else {"archived": owner == "oldorg"}

    async def get_latest_tag(self, owner, repo):
        return "v9.0.0"

    async def get_commit_date(self, owner, repo, sha):
        return "2020-01-01T00:00:00Z"

    async def get_latest_tag_commit_date(self, owner, repo):
        return "2024-01-01T00:00:00Z"

    async def resolve_tag_to_sha(self, owner, repo, tag):
        return "a" * 40


def _dump(issues):
    return sorted(json.dumps(i, sort_keys=True, default=str) for i in issues)


async def _audit_corpus():
    out = {}
    client = FakeClient()
    repo_actions = []
    for f in sorted(GOLDEN.glob("*.yml")):
        text = f.read_text()
        data = yaml.safe_load(text)
        if "action" in f.name:
            dockerfile, js = f.with_suffix(".Dockerfile"), f.with_suffix(".js")
            for ref in (f"acme/{f.stem}@main", "acme/x@v1"):
                out[f"{f.name} {ref}"] = _dump(SecurityAuditor.audit_action(
                    ref, data, js.read_text() if js.exists() else None,
                    dockerfile.read_text() if dockerfile.exists() else None))
            continue
        if True in data:  # PyYAML parses a bare `on:` key as True
            data["on"] = data.pop(True)
        for public in (True, False):
            out[f"{f.name} public={public}"] = _dump(await SecurityAuditor.audit_workflow(data, text, client, "acme/repo", public))
        out[f"{f.name} bare"] = _dump(await SecurityAuditor.audit_workflow(data, None, None, None, False))
        repo_actions.append({"workflow_name": f.name, "workflow_path": f".github/workflows/{f.name}",
                             "workflow": data, "actions": re.findall(r"uses:\s*([^\s#]+@[^\s#]+)", text)})
    for ref in ("acme/x", "acme/x@main", "acme/x@deadbeefcafe", "acme/x@1.2", "acme/x@release-1",
                "docker://alpine:3", "docker://alpine@sha256:abc"):
        out[f"bare-action {ref}"] = _dump(SecurityAuditor.audit_action(ref, None, None, None))
    out["repository"] = _dump(SecurityAuditor.audit_repository(repo_actions))
    return out


async def test_findings_match_golden(monkeypatch):
    # TruffleHog may or may not be installed; keep the result independent of it.
    monkeypatch.setattr(trufflehog_secret_detected, "run_trufflehog", lambda content: iter(()))
    actual = await _audit_corpus()
    if os.environ.get("UPDATE_GOLDEN"):
        EXPECTED.write_text(json.dumps(actual, indent=1, sort_keys=True) + "\n")
        pytest.skip("golden/expected.json regenerated")
    expected = json.loads(EXPECTED.read_text())
    assert actual.keys() == expected.keys()
    for key in expected:
        missing = sorted(set(expected[key]) - set(actual[key]))
        unexpected = sorted(set(actual[key]) - set(expected[key]))
        assert not missing and not unexpected, f"{key}\n  missing: {missing}\n  unexpected: {unexpected}"
        assert actual[key] == expected[key], f"{key}: duplicate findings changed"


def test_every_rule_fires_somewhere_in_the_corpus():
    expected = json.loads(EXPECTED.read_text())
    reported = {json.loads(issue)["type"] for issues in expected.values() for issue in issues}
    from rules.registry import all_rules
    silent = [r.id for r in all_rules() if not ({r.id, *r.types} & reported) and r.id != "trufflehog_secret_detected"]
    assert silent == [], f"add a sample to golden/ that triggers: {silent}"
