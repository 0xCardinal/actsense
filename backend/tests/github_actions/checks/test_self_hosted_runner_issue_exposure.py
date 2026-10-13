from rules.github_actions.checks.self_hosted_runner_issue_exposure import check


def test_self_hosted_runner_issue_exposure():
    """Test detection of self-hosted runner issue exposure."""
    workflow = {
        "name": "Issue Self-hosted",
        "on": {
            "issues": {}
        },
        "jobs": {
            "test": {
                "runs-on": "self-hosted",
                "steps": [{"name": "Test", "run": "echo test"}]
            }
        }
    }

    issues = check(workflow, is_public_repo=True)
    issue_issues = [i for i in issues if i.get("type") == "self_hosted_runner_issue_exposure"]
    assert len(issue_issues) > 0
    assert "actsense.dev/vulnerabilities/self_hosted_runner_issue_exposure" in issue_issues[0]["evidence"]["vulnerability"]
