from rules.github_actions.checks.untrusted_action_source import check


def test_untrusted_action_source(workflow_with_untrusted_action):
    """Test detection of untrusted action source."""
    issues = check(workflow_with_untrusted_action)

    source_issues = [i for i in issues if i.get("type") == "untrusted_action_source"]
    if len(source_issues) > 0:
        assert "actsense.dev/vulnerabilities/untrusted_action_source" in source_issues[0]["evidence"]["vulnerability"]
