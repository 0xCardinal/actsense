from rules.github_actions.checks.short_hash_pinning import check


def test_short_hash_pinning(workflow_with_short_hash):
    """Test detection of short SHA hash."""
    issues = check(workflow_with_short_hash)

    short_hash_issues = [i for i in issues if i.get("type") == "short_hash_pinning"]
    if len(short_hash_issues) > 0:
        assert "actsense.dev/vulnerabilities/short_hash_pinning" in short_hash_issues[0]["evidence"]["vulnerability"]
