from rules.github_actions.checks.self_hosted_runner import check


def test_self_hosted_runner_detection(workflow_with_self_hosted_runner):
    """Test detection of self-hosted runners."""
    issues = check(workflow_with_self_hosted_runner)

    runner_issues = [i for i in issues if i.get("type") == "self_hosted_runner"]
    assert len(runner_issues) > 0
    assert "actsense.dev/vulnerabilities/self_hosted_runner" in runner_issues[0]["evidence"]["vulnerability"]
