from rules.github_actions.checks.token_permission_escalation import check


def _wf(run):
    return {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest", "steps": [{"run": run}]}}}


def test_flags_base64_encoding_the_token():
    issues = check(_wf('echo "$GITHUB_TOKEN" | base64'))
    assert len(issues) == 1
    assert issues[0]["type"] == "token_permission_escalation"


def test_flags_git_credential_helper_with_token():
    assert len(check(_wf("git config --global credential.helper token"))) == 1


def test_ignores_plain_bearer_token_use():
    assert check(_wf('curl -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user')) == []
