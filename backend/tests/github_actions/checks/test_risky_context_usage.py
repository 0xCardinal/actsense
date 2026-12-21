from rules.github_actions.checks.risky_context_usage import check
import pytest
from rules.github_actions.checks.risky_context_usage import check_composite


def _wf(steps, on="push", **job):
    return {"on": on, "jobs": {"a": {"runs-on": "ubuntu-latest", "steps": steps, **job}}}


def test_risky_context_issue_title():
    """Test detection of risky context usage with issue.title (direct in run command - critical)."""
    workflow = {
        "name": "Process Issue",
        "on": {
            "issues": {}
        },
        "jobs": {
            "process": {
                "runs-on": "ubuntu-latest",
                "steps": [
                    {
                        "name": "Process",
                        "run": "echo ${{ github.event.issue.title }}"
                    }
                ]
            }
        }
    }

    issues = check(workflow)
    risky_issues = [i for i in issues if i.get("type") == "risky_context_usage"]
    assert len(risky_issues) > 0
    # Direct use in run command should be critical
    assert risky_issues[0]["severity"] == "critical"
    assert "github.event.issue.title" in risky_issues[0]["evidence"]["risky_contexts"]
    assert risky_issues[0]["evidence"]["usage_location"] == "run_command"
    assert "actsense.dev/vulnerabilities/risky_context_usage" in risky_issues[0]["evidence"]["vulnerability"]


def test_risky_context_pull_request_body():
    """Test detection of risky context usage with pull_request.body."""
    workflow = {
        "name": "Process PR",
        "on": {
            "pull_request": {}
        },
        "jobs": {
            "process": {
                "runs-on": "ubuntu-latest",
                "steps": [
                    {
                        "name": "Process",
                        "run": "echo ${{ github.event.pull_request.body }}"
                    }
                ]
            }
        }
    }

    issues = check(workflow)
    risky_issues = [i for i in issues if i.get("type") == "risky_context_usage"]
    assert len(risky_issues) > 0
    assert risky_issues[0]["severity"] == "critical"
    assert "github.event.pull_request.body" in risky_issues[0]["evidence"]["risky_contexts"]


def test_risky_context_ref_name():
    """Test detection of risky context usage with github.ref_name."""
    workflow = {
        "name": "Process Ref",
        "on": ["push"],
        "jobs": {
            "process": {
                "runs-on": "ubuntu-latest",
                "steps": [
                    {
                        "name": "Process",
                        "run": "echo ${{ github.ref_name }}"
                    }
                ]
            }
        }
    }

    issues = check(workflow)
    risky_issues = [i for i in issues if i.get("type") == "risky_context_usage"]
    assert len(risky_issues) > 0
    assert risky_issues[0]["severity"] == "critical"
    assert "github.ref_name" in risky_issues[0]["evidence"]["risky_contexts"]


def test_risky_context_in_env():
    """Test detection of risky context usage in environment variables (low severity: the safe pattern)."""
    workflow = {
        "name": "Process Issue",
        "on": {
            "issues": {}
        },
        "jobs": {
            "process": {
                "runs-on": "ubuntu-latest",
                "steps": [
                    {
                        "name": "Process",
                        "env": {
                            "ISSUE_TITLE": "${{ github.event.issue.title }}"
                        },
                        "run": "echo $ISSUE_TITLE"
                    }
                ]
            }
        }
    }

    issues = check(workflow)
    risky_issues = [i for i in issues if i.get("type") == "risky_context_usage"]
    assert len(risky_issues) > 0
    # Passing through env is GitHub's recommended mitigation, so it is only
    # reported as a low-severity reminder to quote/validate the variable.
    assert risky_issues[0]["severity"] == "low"
    assert "github.event.issue.title" in risky_issues[0]["evidence"]["risky_contexts"]
    assert risky_issues[0]["evidence"]["usage_location"] == "environment_variable"


def test_risky_context_generic_suffix():
    """Test detection of risky context with generic suffix pattern."""
    workflow = {
        "name": "Process Custom",
        "on": ["push"],
        "jobs": {
            "process": {
                "runs-on": "ubuntu-latest",
                "steps": [
                    {
                        "name": "Process",
                        "run": "echo ${{ github.event.custom_event.body }}"
                    }
                ]
            }
        }
    }

    issues = check(workflow)
    risky_issues = [i for i in issues if i.get("type") == "risky_context_usage"]
    assert len(risky_issues) > 0
    assert risky_issues[0]["severity"] == "critical"
    # Should detect the .body suffix pattern
    assert any("body" in ctx for ctx in risky_issues[0]["evidence"]["risky_contexts"])


def test_no_risky_context():
    """Test workflow without risky context usage."""
    workflow = {
        "name": "Safe Workflow",
        "on": ["push"],
        "jobs": {
            "test": {
                "runs-on": "ubuntu-latest",
                "steps": [
                    {
                        "name": "Test",
                        "run": "echo ${{ github.repository }}"
                    }
                ]
            }
        }
    }

    issues = check(workflow)
    risky_issues = [i for i in issues if i.get("type") == "risky_context_usage"]
    assert len(risky_issues) == 0


def test_head_ref_in_run_is_detected():
    wf = _wf([{"run": "echo ${{ github.head_ref }}"}], on="pull_request")
    found = check(wf)
    assert found and found[0]["severity"] == "critical"


def test_expression_with_fallback_is_detected():
    wf = _wf([{"run": "echo \"${{ github.event.issue.title || 'none' }}\""}], on="issues")
    assert check(wf)[0]["severity"] == "critical"


def test_env_passthrough_is_low():
    wf = _wf([{"env": {"T": "${{ github.event.issue.title }}"}, "run": 'echo "$T"'}], on="issues")
    assert [i["severity"] for i in check(wf)] == ["low"]


@pytest.mark.parametrize("expr", [
    "${{ github.event.pull_request.number }}",
    "${{ github.event.pull_request.head.sha }}",
    "${{ github.event.repository.name }}",
    "${{ github.event.repository.default_branch }}",
])
def test_ignores_non_attacker_controlled_contexts(expr):
    wf = {"on": "pull_request_target", "jobs": {"a": {"steps": [{"run": f"echo {expr}"}]}}}
    assert check(wf) == []


def test_github_script_input_is_left_to_script_injection():
    wf = {"jobs": {"a": {"steps": [{"uses": "actions/github-script@v7",
                                    "with": {"script": "console.log('${{ github.event.issue.title }}')"}}]}}}
    assert check(wf) == []


def test_env_file_write_is_left_to_env_injection_rules():
    wf = {"jobs": {"a": {"steps": [{"name": "w", "run": 'echo "T=${{ github.event.issue.title }}" >> $GITHUB_ENV'}]}}}
    assert check(wf) == []


def test_composite_action_steps_are_checked():
    action = {"runs": {"using": "composite", "steps": [{"shell": "bash", "run": "echo ${{ github.head_ref }}"}]}}
    issues = check_composite(action, "o/r@v1")
    assert len(issues) == 1 and issues[0]["action"] == "o/r@v1" and issues[0]["severity"] == "critical"
