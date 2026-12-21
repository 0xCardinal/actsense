from rules.github_actions.checks.public_repo_self_hosted_environment import check


def _wf(runs_on, environment="prod"):
    return {"jobs": {"deploy": {"runs-on": runs_on, "environment": environment, "steps": [{"run": "x"}]}}}


def test_flags_public_self_hosted_with_environment():
    issues = check(_wf("self-hosted"), True)
    assert len(issues) == 1
    assert issues[0]["type"] == "public_repo_self_hosted_environment"


def test_ignores_private_repositories():
    assert check(_wf("self-hosted"), False) == []


def test_ignores_hosted_runners_and_jobs_without_environment():
    assert check(_wf("ubuntu-latest"), True) == []
    assert check(_wf("self-hosted", environment=None), True) == []
