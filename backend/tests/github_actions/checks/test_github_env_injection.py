import pytest

from rules.github_actions.checks.github_env_injection import check, check_composite


def test_github_env_injection_critical():
    wf = {
        "on": {"pull_request_target": {}},
        "permissions": {"contents": "read"},
        "jobs": {"j": {"runs-on": "ubuntu-latest", "steps": [
            {"run": 'echo "FOO=${{ github.event.issue.title }}" >> $GITHUB_ENV'}
        ]}},
    }
    issues = check(wf)
    env_issues = [i for i in issues if i["type"] == "github_env_injection"]
    assert len(env_issues) == 1
    assert env_issues[0]["severity"] == "critical"
    assert "actsense.dev/vulnerabilities/github_env_injection" in env_issues[0]["evidence"]["vulnerability"]


def test_github_env_injection_multiline_var():
    # untrusted value stored in a shell var, then written to the sink later
    wf = {"jobs": {"j": {"runs-on": "ubuntu-latest", "steps": [
        {"run": 'TITLE="${{ github.event.issue.title }}"\necho "T=$TITLE" >> $GITHUB_ENV'}
    ]}}}
    assert any(i["type"] == "github_env_injection"
               for i in check(wf))


def test_ignores_non_user_controllable_values():
    wf = {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest", "steps": [
        {"run": 'echo "FOO=bar" >> $GITHUB_ENV'},
        {"run": 'echo "SHA=${{ github.sha }}" >> $GITHUB_ENV'},
        {"run": 'echo "V=${{ matrix.node }}" >> $GITHUB_ENV'},
    ]}}}
    assert check(wf) == []


@pytest.mark.parametrize("expr", [
    "${{ github.event.pull_request.number }}",
    "${{ github.event.pull_request.head.sha }}",
    "${{ github.event.repository.name }}",
    "${{ github.event.repository.default_branch }}",
])
def test_ignores_non_attacker_controlled_contexts(expr):
    wf = {"on": "pull_request_target", "jobs": {"a": {"steps": [{"run": f"echo {expr} >> $GITHUB_ENV"}]}}}
    assert check(wf) == []


def test_composite_action_steps_are_checked():
    action = {"runs": {"using": "composite", "steps": [
        {"shell": "bash", "run": 'echo "T=${{ github.event.issue.title }}" >> $GITHUB_ENV'}]}}
    issues = check_composite(action, "o/r@v1")
    assert len(issues) == 1 and issues[0]["action"] == "o/r@v1" and issues[0]["job"] is None
    assert issues[0]["message"].startswith("Composite action writes")
