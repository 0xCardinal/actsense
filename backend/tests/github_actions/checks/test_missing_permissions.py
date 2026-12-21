from rules.github_actions.checks.missing_permissions import check


def test_flags_workflow_without_permissions():
    wf = {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest", "steps": [
        {"run": "echo hi"}
    ]}}}
    issues = check(wf)
    assert len(issues) == 1
    assert issues[0]["type"] == "missing_permissions"


def test_ignores_explicit_top_level():
    wf = {"on": ["push"], "permissions": {"contents": "read"},
          "jobs": {"j": {"runs-on": "ubuntu-latest", "steps": [{"run": "echo hi"}]}}}
    assert check(wf) == []


def test_ignores_when_every_job_is_explicit():
    wf = {"on": ["push"], "jobs": {"j": {
        "runs-on": "ubuntu-latest", "permissions": {"contents": "read"},
        "steps": [{"run": "echo hi"}]
    }}}
    assert check(wf) == []
