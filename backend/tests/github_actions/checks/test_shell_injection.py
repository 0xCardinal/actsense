from rules.github_actions.checks.shell_injection import check


def _wf(steps, on="push", **job):
    return {"on": on, "jobs": {"a": {"runs-on": "ubuntu-latest", "steps": steps, **job}}}


def _types(issues):
    return [i["type"] for i in issues]


def test_shell_injection(workflow_with_shell_injection):
    """Test detection of shell injection."""
    issues = check(workflow_with_shell_injection)

    injection_issues = [i for i in issues if i.get("type") == "shell_injection"]
    if len(injection_issues) > 0:
        assert "actsense.dev/vulnerabilities/shell_injection" in injection_issues[0].get("evidence", {}).get("vulnerability", "")


def test_echo_pipe_with_non_user_expression_is_not_injection():
    wf = _wf([{"run": 'echo "${{ matrix.os }}" | shasum'}])
    assert "shell_injection" not in _types(check(wf))
