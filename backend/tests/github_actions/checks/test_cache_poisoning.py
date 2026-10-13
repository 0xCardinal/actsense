from rules.github_actions.checks.cache_poisoning import check


def test_flags_cache_under_dangerous_trigger():
    wf = {"on": {"pull_request_target": {}}, "jobs": {"j": {
        "runs-on": "ubuntu-latest", "steps": [{"uses": "actions/cache@v4"}]
    }}}
    issues = check(wf)
    assert len(issues) == 1
    assert issues[0]["type"] == "cache_poisoning"


def test_flags_setup_action_cache_input():
    wf = {"on": {"workflow_run": {}}, "jobs": {"j": {
        "runs-on": "ubuntu-latest",
        "steps": [{"uses": "actions/setup-node@v4", "with": {"cache": "npm"}}]
    }}}
    assert len(check(wf)) == 1


def test_ignores_safe_trigger():
    wf = {"on": ["push"], "jobs": {"j": {
        "runs-on": "ubuntu-latest", "steps": [{"uses": "actions/cache@v4"}]
    }}}
    assert check(wf) == []
