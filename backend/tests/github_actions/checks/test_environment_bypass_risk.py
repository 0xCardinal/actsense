from rules.github_actions.checks.environment_bypass_risk import check


def _wf(on, run):
    return {"on": on, "jobs": {"j": {"runs-on": "ubuntu-latest", "steps": [{"run": run}]}}}


def test_flags_workflow_run_from_pull_request():
    issues = check(_wf(["pull_request"], "gh workflow run deploy.yml"))
    assert len(issues) == 1
    assert issues[0]["type"] == "environment_bypass_risk"
    assert issues[0]["evidence"]["pattern"] == "GitHub CLI workflow run"


def test_flags_pull_request_target():
    assert len(check(_wf({"pull_request_target": {}}, "gh api repos/o/r/dispatches -f event_type=repository_dispatch"))) == 1


def test_ignores_push_trigger():
    assert check(_wf(["push"], "gh workflow run deploy.yml")) == []
