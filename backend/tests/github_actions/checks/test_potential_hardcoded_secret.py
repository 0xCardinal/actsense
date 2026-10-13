from rules.github_actions.checks.potential_hardcoded_secret import check


def test_flags_token_under_secret_looking_key(workflow_with_secrets):
    issues = check(workflow_with_secrets)
    assert len(issues) == 1
    assert issues[0]["type"] == "potential_hardcoded_secret"
    assert issues[0]["severity"] == "critical"
    assert issues[0]["path"] == "jobs.build.steps[0].env.API_KEY"


def test_flags_inline_key_value():
    wf = {"jobs": {"j": {"steps": [{"run": "curl -H 'token: abcdefghij0123456789abcd' https://x"}]}}}
    assert len(check(wf)) == 1


def test_no_secrets_in_workflow(sample_workflow):
    assert check(sample_workflow) == []


def test_readable_cache_key_is_not_a_secret():
    wf = {"jobs": {"a": {"steps": [{"uses": "actions/cache@v4", "with": {"key": "linux-node-modules-build-cache"}}]}}}
    assert check(wf) == []
