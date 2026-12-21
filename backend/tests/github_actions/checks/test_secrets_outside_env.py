from rules.github_actions.checks.secrets_outside_env import check


def test_flags_secret_in_run():
    wf = {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest",
          "steps": [{"run": "deploy --token ${{ secrets.TOKEN }}"}]}}}
    issues = check(wf)
    assert len(issues) == 1 and issues[0]["type"] == "secrets_outside_env"


def test_ignores_secret_passed_through_env():
    wf = {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest",
          "steps": [{"run": 'deploy --token "$TOKEN"', "env": {"TOKEN": "${{ secrets.TOKEN }}"}}]}}}
    assert check(wf) == []


def test_skips_self_hosted_runners():
    wf = {"on": ["push"], "jobs": {"j": {"runs-on": "self-hosted",
          "steps": [{"run": "x ${{ secrets.TOKEN }}"}]}}}
    assert check(wf) == []
