from rules.github_actions.checks.github_token_write_all import check


def test_github_token_write_all(workflow_with_write_all_permissions):
    """Test detection of write-all permissions."""
    issues = check(workflow_with_write_all_permissions)

    write_all_issues = [i for i in issues if i.get("type") == "github_token_write_all"]
    assert len(write_all_issues) > 0
    assert write_all_issues[0]["severity"] == "high"
    assert "actsense.dev/vulnerabilities/github_token_write_all" in write_all_issues[0]["evidence"]["vulnerability"]
