"""Golden test: every finding for the sample GitLab CI/CD configurations in ``golden/``.

Any change to what a rule reports, messages, evidence and line numbers
included, shows up as a diff against ``golden/expected.json``. After an
intended change, regenerate it with:

    UPDATE_GOLDEN=1 uv run pytest tests/gitlab_ci/test_golden.py
"""
import json
import os
from pathlib import Path

import pytest

from gitlab_auditor import GitLabAuditor
from rules.registry import all_rules

GOLDEN = Path(__file__).parent / "golden"
EXPECTED = GOLDEN / "expected.json"


async def _audit_corpus():
    out = {}
    for f in sorted(GOLDEN.glob("*.gitlab-ci.yml")):
        issues = await GitLabAuditor.audit_pipeline(f.read_text())
        out[f.name] = sorted(json.dumps(i, sort_keys=True) for i in issues)
    return out


async def test_findings_match_golden():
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
    silent = [r.id for r in all_rules("gitlab_ci") if r.id not in reported]
    assert silent == [], f"add a sample to golden/ that triggers: {silent}"


def test_hardened_pipeline_has_no_high_or_critical_findings():
    expected = json.loads(EXPECTED.read_text())["hardened.gitlab-ci.yml"]
    assert [json.loads(i)["type"] for i in expected if json.loads(i)["severity"] in ("high", "critical")] == []
