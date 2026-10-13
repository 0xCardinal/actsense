from rules.github_actions.checks.hardcoded_container_credentials import check


def test_flags_container_password():
    wf = {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest",
          "container": {"image": "reg/img", "credentials": {"username": "u", "password": "hunter2"}}}}}
    issues = check(wf)
    assert len(issues) == 1 and issues[0]["type"] == "hardcoded_container_credentials"


def test_flags_service_password():
    wf = {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest",
          "services": {"db": {"image": "postgres", "credentials": {"password": "p"}}}}}}
    assert len(check(wf)) == 1


def test_ignores_secret_reference():
    wf = {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest",
          "container": {"image": "reg/img", "credentials": {"password": "${{ secrets.REG }}"}}}}}
    assert check(wf) == []
