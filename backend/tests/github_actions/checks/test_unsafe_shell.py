from rules.github_actions.checks.unsafe_shell import check


def _wf(steps, on="push", **job):
    return {"on": on, "jobs": {"a": {"runs-on": "ubuntu-latest", "steps": steps, **job}}}


def _types(issues):
    return [i["type"] for i in issues]


def test_unsafe_shell(workflow_with_unsafe_shell):
    """Test detection of unsafe shell without -e flag."""
    issues = check(workflow_with_unsafe_shell)

    unsafe_shell_issues = [i for i in issues if i.get("type") == "unsafe_shell"]
    assert len(unsafe_shell_issues) > 0
    assert "actsense.dev/vulnerabilities/unsafe_shell" in unsafe_shell_issues[0]["evidence"]["vulnerability"]


def test_shell_bash_already_has_errexit():
    assert "unsafe_shell" not in _types(check(_wf([{"run": "x", "shell": "bash"}])))


def test_custom_bash_template_without_e():
    assert "unsafe_shell" in _types(check(_wf([{"run": "x", "shell": "bash {0}"}])))
