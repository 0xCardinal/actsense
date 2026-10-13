from rules.github_actions.checks.excessive_secret_exposure import check


def test_flags_tojson_secrets_in_step_env():
    wf = {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest", "steps": [
        {"uses": "some/action@v1", "env": {"ALL": "${{ toJson(secrets) }}"}}
    ]}}}
    issues = check(wf)
    assert len(issues) == 1
    assert issues[0]["type"] == "excessive_secret_exposure"
    assert issues[0]["severity"] == "high"


def test_flags_job_and_workflow_env():
    wf_job = {"jobs": {"j": {"env": {"ALL": "${{ toJson(secrets) }}"}, "steps": []}}}
    wf_wf = {"env": {"ALL": "${{ toJson(secrets) }}"}, "jobs": {}}
    assert len(check(wf_job)) == 1
    assert len(check(wf_wf)) == 1


def test_ignores_single_secret():
    wf = {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest", "steps": [
        {"uses": "some/action@v1", "env": {"TOKEN": "${{ secrets.MY_TOKEN }}"}}
    ]}}}
    assert check(wf) == []


def test_ignores_tojson_of_one_secret():
    wf = {"jobs": {"j": {"steps": [{"run": "echo ${{ toJson(secrets.FOO) }}"}]}}}
    assert check(wf) == []
