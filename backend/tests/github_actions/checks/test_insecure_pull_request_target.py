import pytest

from rules.github_actions.checks.insecure_pull_request_target import check


def _wf(steps, on="push", **job):
    return {"on": on, "jobs": {"a": {"runs-on": "ubuntu-latest", "steps": steps, **job}}}


def test_insecure_pull_request_target(workflow_with_pull_request_target):
    """Test detection of insecure pull_request_target."""
    issues = check(workflow_with_pull_request_target)

    pr_target_issues = [i for i in issues if i.get("type") == "insecure_pull_request_target"]
    assert len(pr_target_issues) > 0
    # Checking out the PR head under pull_request_target is the "pwn request" pattern.
    assert pr_target_issues[0]["severity"] == "critical"
    assert "actsense.dev/vulnerabilities/insecure_pull_request_target" in pr_target_issues[0]["evidence"]["vulnerability"]


@pytest.mark.parametrize("ref", [
    "${{ github.event.pull_request.head.sha }}",
    "${{ github.head_ref }}",
    "refs/pull/${{ github.event.number }}/merge",
])
def test_checkout_of_pr_code_is_critical(ref):
    wf = _wf([{"uses": "actions/checkout@v4", "with": {"ref": ref}}], on={"pull_request_target": {}})
    found = [i for i in check(wf) if i["type"] == "insecure_pull_request_target"]
    assert found and found[0]["severity"] == "critical"


def test_flags_workflow_with_pull_request_target(workflow_with_pull_request_target):
    issues = check(workflow_with_pull_request_target)
    pr_target_issues = [i for i in issues if i.get("type") == "insecure_pull_request_target"]
    assert len(pr_target_issues) > 0


def test_default_checkout_is_base_commit_and_safe():
    wf = {"on": {"pull_request_target": {}}, "jobs": {"a": {"steps": [{"uses": "actions/checkout@v4"}]}}}
    assert check(wf) == []
