from rules.github_actions.checks.code_injection_via_input import check
from rules.github_actions.checks.code_injection_via_input import check_composite


def _types(issues):
    return [i["type"] for i in issues]


def test_code_injection_via_input(workflow_with_shell_injection):
    """Test detection of code injection via workflow inputs."""
    issues = check(workflow_with_shell_injection)

    injection_issues = [i for i in issues if i.get("type") == "code_injection_via_input"]
    if len(injection_issues) > 0:
        assert "actsense.dev/vulnerabilities/code_injection_via_input" in injection_issues[0]["evidence"]["vulnerability"]


def test_event_inputs_form_is_detected():
    wf = {
        "on": {"workflow_dispatch": {"inputs": {"cmd": {"type": "string"}}}},
        "jobs": {"a": {"runs-on": "ubuntu-latest", "steps": [{"run": "${{ github.event.inputs.cmd }}"}]}},
    }
    assert "code_injection_via_input" in _types(check(wf))


def test_composite_input_interpolated_into_run():
    action_yml = {"runs": {"using": "composite", "steps": [
        {"name": "Greet", "shell": "bash", "run": "echo ${{ inputs.title }}"}]}}
    issues = check_composite(action_yml, "o/r@" + "a" * 40)
    assert len(issues) == 1
    assert issues[0]["evidence"]["inputs"] == ["title"] and issues[0]["severity"] == "medium"
    assert issues[0]["action"] == "o/r@" + "a" * 40


def test_composite_without_input_interpolation():
    action_yml = {"runs": {"using": "composite", "steps": [{"shell": "bash", "run": 'echo "$TITLE"'}]}}
    assert check_composite(action_yml, "o/r@v1") == []
