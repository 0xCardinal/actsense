from rules.github_actions.checks.dangerous_event import check


def test_dangerous_event_workflow_run():
    """Test detection of workflow_run event."""
    workflow = {
        "name": "Workflow Run",
        "on": {
            "workflow_run": {
                "workflows": ["other-workflow"],
                "types": ["completed"]
            }
        },
        "jobs": {
            "test": {
                "runs-on": "ubuntu-latest",
                "steps": [{"name": "Test", "run": "echo test"}]
            }
        }
    }

    issues = check(workflow)
    event_issues = [i for i in issues if i.get("type") == "dangerous_event"]
    assert len(event_issues) > 0
    assert "actsense.dev/vulnerabilities/dangerous_event" in event_issues[0]["evidence"]["vulnerability"]


def test_default_checkout_under_pull_request_target_is_a_dangerous_event():
    wf = {"on": {"pull_request_target": {}}, "jobs": {"a": {"steps": [{"uses": "actions/checkout@v4"}]}}}
    issues = check(wf)
    assert len(issues) == 1 and issues[0]["event"] == "pull_request_target" and issues[0]["severity"] == "high"


def test_not_reported_when_head_checkout_is_reported():
    wf = {"on": {"pull_request_target": {}}, "jobs": {"a": {"steps": [
        {"uses": "actions/checkout@v4", "with": {"ref": "${{ github.event.pull_request.head.sha }}"}}]}}}
    assert check(wf) == []
