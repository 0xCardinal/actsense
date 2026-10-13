from rules.github_actions.checks.runner_label_confusion import check


def _wf(runs_on):
    return {"on": ["push"], "jobs": {"build": {"runs-on": runs_on, "steps": [{"run": "make"}]}}}


def test_flags_self_hosted_mixed_with_hosted_label():
    issues = check(_wf(["self-hosted", "ubuntu-latest"]))
    assert len(issues) == 1
    assert issues[0]["type"] == "runner_label_confusion"
    assert issues[0]["evidence"]["confusing_labels"] == ["ubuntu-latest"]


def test_ignores_generic_os_labels():
    assert check(_wf(["self-hosted", "linux", "x64"])) == []


def test_ignores_hosted_only_jobs():
    assert check(_wf("ubuntu-latest")) == []
