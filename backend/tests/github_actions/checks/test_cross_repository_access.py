from rules.github_actions.checks.cross_repository_access import check


def test_cross_repository_access(workflow_with_cross_repo_access):
    """Test detection of cross-repository access."""
    issues = check(workflow_with_cross_repo_access, current_repo="owner/repo")

    cross_repo_issues = [i for i in issues if i.get("type") == "cross_repository_access"]
    assert len(cross_repo_issues) > 0
    assert "actsense.dev/vulnerabilities/cross_repository_access" in cross_repo_issues[0]["evidence"]["vulnerability"]


def test_flags_workflow_with_cross_repo_access(workflow_with_cross_repo_access):
    issues = check(workflow_with_cross_repo_access, "owner/repo")
    cross_repo_issues = [i for i in issues if i.get("type") == "cross_repository_access"]
    assert len(cross_repo_issues) > 0
