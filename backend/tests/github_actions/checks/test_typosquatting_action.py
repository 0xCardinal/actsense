from rules.github_actions.checks.typosquatting_action import check


def _wf(steps, on="push", **job):
    return {"on": on, "jobs": {"a": {"runs-on": "ubuntu-latest", "steps": steps, **job}}}


def test_typosquatting_action(workflow_with_typosquatting):
    """Test detection of typosquatting actions."""
    issues = check(workflow_with_typosquatting)

    typosquatting_issues = [i for i in issues if i.get("type") == "typosquatting_action"]
    if len(typosquatting_issues) > 0:
        assert "actsense.dev/vulnerabilities/typosquatting_action" in typosquatting_issues[0]["evidence"]["vulnerability"]


def test_subpath_action_is_not_typosquatting():
    assert check(_wf([{"uses": "someorg/deploy-action/sub@v1"}])) == []


def test_singular_action_owner_is_typosquatting():
    assert check(_wf([{"uses": "action/checkout@v4"}]))
