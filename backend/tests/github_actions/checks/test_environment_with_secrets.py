from rules.github_actions.checks.environment_with_secrets import check


def test_flags_named_environment_with_secrets():
    wf = {"jobs": {"deploy": {"environment": {"name": "production"},
                              "steps": [{"run": "deploy", "env": {"T": "${{ secrets.TOKEN }}"}}]}}}
    issues = check(wf)
    assert len(issues) == 1
    assert issues[0]["type"] == "environment_with_secrets"
    assert issues[0]["environment"] == "production"


def test_ignores_environment_without_secrets():
    wf = {"jobs": {"deploy": {"environment": {"name": "production"}, "steps": [{"run": "deploy"}]}}}
    assert check(wf) == []
