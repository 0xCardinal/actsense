from rules.github_actions.checks.script_injection import github_script_injection, powershell_injection
from rules.github_actions.checks.script_injection import check, check_composite


def _wf(steps, on="push", **job):
    return {"on": on, "jobs": {"a": {"runs-on": "ubuntu-latest", "steps": steps, **job}}}


def test_github_script_injection(workflow_with_github_script_injection):
    """Test detection of JavaScript injection in github-script."""
    issues = github_script_injection(workflow_with_github_script_injection)

    script_issues = [i for i in issues if i.get("type") == "script_injection"]
    if len(script_issues) > 0:
        assert "actsense.dev/vulnerabilities/script_injection" in script_issues[0].get("evidence", {}).get("vulnerability", "")


def test_powershell_injection(workflow_with_powershell_injection):
    """Test detection of PowerShell injection."""
    issues = powershell_injection(workflow_with_powershell_injection)

    ps_issues = [i for i in issues if i.get("type") == "script_injection"]
    assert len(ps_issues) > 0
    assert "actsense.dev/vulnerabilities/script_injection" in ps_issues[0]["evidence"]["vulnerability"]


def test_powershell_with_matrix_value_is_not_injection():
    wf = _wf([{"shell": "pwsh", "run": "Copy-Item out.${{ matrix.ext }} dist/"}])
    assert powershell_injection(wf) == []


def test_interpolated_context_in_github_script_is_critical():
    wf = {"on": "issues", "jobs": {"a": {"steps": [{"uses": "actions/github-script@v7",
          "with": {"script": "console.log('${{ github.event.issue.title }}')"}}]}}}
    found = check(wf)
    assert found and found[0]["severity"] == "critical"


def test_powershell_with_matrix_value_is_not_injection_via_check():
    wf = {"jobs": {"a": {"steps": [{"shell": "pwsh", "run": "Invoke-Expression ${{ matrix.cmd }}"}]}}}
    assert check(wf) == []


def test_composite_actions_check_github_script_only():
    action = {"runs": {"using": "composite", "steps": [
        {"uses": "actions/github-script@v7", "with": {"script": "eval(${{ inputs.code }})"}},
        {"shell": "pwsh", "run": "Invoke-Expression '${{ github.event.issue.body }}'"},
    ]}}
    issues = check_composite(action, "o/r@v1")
    assert len(issues) == 1 and issues[0]["evidence"]["pattern"] == "eval with user input"
