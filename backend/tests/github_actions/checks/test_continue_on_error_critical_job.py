from rules.github_actions.checks.continue_on_error_critical_job import check


def test_flags_critical_job():
    wf = {"jobs": {"deploy": {"continue-on-error": True, "steps": []}}}
    issues = check(wf)
    assert len(issues) == 1
    assert issues[0]["type"] == "continue_on_error_critical_job"


def test_flags_critical_step_in_critical_job():
    wf = {"jobs": {"build": {"steps": [{"name": "Run tests", "continue-on-error": True}]}}}
    issues = check(wf)
    assert len(issues) == 1 and issues[0]["step"] == "Run tests"


def test_ignores_non_critical_job():
    wf = {"jobs": {"docs": {"continue-on-error": True, "steps": [{"name": "Run tests", "continue-on-error": True}]}}}
    assert check(wf) == []


def test_ignores_non_critical_step():
    wf = {"jobs": {"build": {"steps": [{"name": "Upload coverage", "continue-on-error": True}]}}}
    assert check(wf) == []
