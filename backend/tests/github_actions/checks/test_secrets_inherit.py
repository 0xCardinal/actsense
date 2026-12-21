from rules.github_actions.checks.secrets_inherit import check


def test_flags_secrets_inherit():
    wf = {"on": ["push"], "jobs": {"call": {
        "uses": "./.github/workflows/reusable.yml", "secrets": "inherit"
    }}}
    issues = check(wf)
    assert len(issues) == 1
    assert issues[0]["type"] == "secrets_inherit"


def test_ignores_explicit_secrets():
    wf = {"on": ["push"], "jobs": {"call": {
        "uses": "./.github/workflows/reusable.yml",
        "secrets": {"token": "${{ secrets.TOKEN }}"}
    }}}
    assert check(wf) == []
