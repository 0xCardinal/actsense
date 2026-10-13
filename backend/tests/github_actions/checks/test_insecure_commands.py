from rules.github_actions.checks.insecure_commands import check


def test_flags_env_flag():
    wf = {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest",
          "env": {"ACTIONS_ALLOW_UNSECURE_COMMANDS": "true"}, "steps": []}}}
    issues = check(wf)
    assert len(issues) == 1 and issues[0]["type"] == "insecure_commands"
    assert issues[0]["severity"] == "high"


def test_flags_deprecated_stdout_command():
    wf = {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest",
          "steps": [{"run": 'echo "::set-env name=FOO::bar"'}]}}}
    assert any(i["type"] == "insecure_commands" for i in check(wf))


def test_ignores_clean_workflow():
    wf = {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest",
          "steps": [{"run": "echo hi"}]}}}
    assert check(wf) == []
