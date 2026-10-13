from rules.github_actions.checks.checkout_full_history import check


def test_checkout_full_history(workflow_with_unsafe_checkout):
    """Test detection of checkout with full history."""
    issues = check(workflow_with_unsafe_checkout)

    history_issues = [i for i in issues if i.get("type") == "checkout_full_history"]
    assert len(history_issues) > 0
    assert "actsense.dev/vulnerabilities/checkout_full_history" in history_issues[0]["evidence"]["vulnerability"]
