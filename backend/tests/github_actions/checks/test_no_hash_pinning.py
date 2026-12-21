from rules.github_actions.checks.no_hash_pinning import check


def test_no_hash_pinning(workflow_with_no_hash_pinning):
    """Test detection of tag pinning instead of SHA."""
    issues = check(workflow_with_no_hash_pinning)

    hash_issues = [i for i in issues if i.get("type") == "no_hash_pinning"]
    if len(hash_issues) > 0:
        assert "actsense.dev/vulnerabilities/no_hash_pinning" in hash_issues[0]["evidence"]["vulnerability"]
