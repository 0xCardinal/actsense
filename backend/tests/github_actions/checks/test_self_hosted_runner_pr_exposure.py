from rules.github_actions.checks.self_hosted_runner_pr_exposure import check


def test_self_hosted_runner_pr_exposure():
    """Test detection of self-hosted runner PR exposure."""
    workflow = {
        "name": "PR Self-hosted",
        "on": {
            "pull_request": {}
        },
        "jobs": {
            "test": {
                "runs-on": "self-hosted",
                "steps": [{"name": "Test", "run": "echo test"}]
            }
        }
    }

    issues = check(workflow, is_public_repo=True)
    pr_issues = [i for i in issues if i.get("type") == "self_hosted_runner_pr_exposure"]
    assert len(pr_issues) > 0
    assert pr_issues[0]["severity"] == "critical"
    assert "actsense.dev/vulnerabilities/self_hosted_runner_pr_exposure" in pr_issues[0]["evidence"]["vulnerability"]
