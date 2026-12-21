from rules.github_actions.checks.self_hosted_runner_secrets_in_run import check


def _wf(runs_on, step):
    return {"on": ["push"], "jobs": {"j": {"runs-on": runs_on, "steps": [step]}}}


def test_flags_secret_in_run_on_self_hosted():
    issues = check(_wf("self-hosted", {"name": "deploy", "run": "deploy --token ${{ secrets.TOKEN }}"}))
    assert len(issues) == 1
    assert issues[0]["type"] == "self_hosted_runner_secrets_in_run"
    assert issues[0]["step"] == "deploy"


def test_flags_runner_group():
    assert len(check(_wf({"group": "prod"}, {"run": "x ${{ secrets.TOKEN }}"}))) == 1


def test_ignores_secret_passed_through_env():
    step = {"run": 'deploy --token "$TOKEN"', "env": {"TOKEN": "${{ secrets.TOKEN }}"}}
    assert check(_wf("self-hosted", step)) == []


def test_ignores_hosted_runner():
    assert check(_wf("ubuntu-latest", {"run": "x ${{ secrets.TOKEN }}"})) == []
