from rules.github_actions.checks.artifact_poisoning import check


def test_flags_download_under_workflow_run():
    wf = {"on": {"workflow_run": {}}, "jobs": {"j": {"runs-on": "ubuntu-latest",
          "steps": [{"uses": "actions/download-artifact@v4"}]}}}
    issues = check(wf)
    assert len(issues) == 1 and issues[0]["type"] == "artifact_poisoning"


def test_ignores_safe_trigger():
    wf = {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest",
          "steps": [{"uses": "actions/download-artifact@v4"}]}}}
    assert check(wf) == []
