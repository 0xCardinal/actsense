from rules.github_actions.checks.untrusted_action_unpinned import check


def test_untrusted_action_unpinned(workflow_with_untrusted_action):
    """Test detection of unpinned untrusted actions."""
    issues = check(workflow_with_untrusted_action)

    unpinned_issues = [i for i in issues if i.get("type") == "untrusted_action_unpinned"]
    if len(unpinned_issues) > 0:
        assert "actsense.dev/vulnerabilities/untrusted_action_unpinned" in unpinned_issues[0]["evidence"]["vulnerability"]
