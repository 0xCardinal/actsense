from rules.github_actions.checks.secret_in_environment import check


def _wf(uses):
    return {"jobs": {"j": {"steps": [{"uses": uses, "env": {"PLAIN": "x", "TOKEN": "${{ secrets.T }}"}}]}}}


def test_flags_secret_env_on_untrusted_action():
    issues = check(_wf("evilcorp/action@v1"))
    assert len(issues) == 1
    assert issues[0]["env_key"] == "TOKEN"


def test_ignores_trusted_and_local_actions():
    assert check(_wf("actions/checkout@v4")) == []
    assert check(_wf("./.github/actions/deploy")) == []


def test_ignores_run_steps():
    wf = {"jobs": {"j": {"steps": [{"run": "deploy", "env": {"TOKEN": "${{ secrets.T }}"}}]}}}
    assert check(wf) == []
