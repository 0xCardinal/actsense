from rules.github_actions.checks.inconsistent_action_version import check


def test_inconsistent_action_versions(workflow_with_inconsistent_versions):
    """Test detection of inconsistent action versions."""
    issues = check(workflow_with_inconsistent_versions)

    inconsistent_issues = [i for i in issues if i.get("type") == "inconsistent_action_version"]
    assert len(inconsistent_issues) > 0
    assert "actsense.dev/vulnerabilities/inconsistent_action_version" in inconsistent_issues[0]["evidence"]["vulnerability"]
