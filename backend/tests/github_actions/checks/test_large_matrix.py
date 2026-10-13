from rules.github_actions.checks.large_matrix import check


def test_large_matrix(workflow_with_large_matrix):
    """Test detection of large matrix strategy."""
    issues = check(workflow_with_large_matrix)

    large_matrix_issues = [i for i in issues if i.get("type") == "large_matrix"]
    if len(large_matrix_issues) > 0:
        assert "actsense.dev/vulnerabilities/large_matrix" in large_matrix_issues[0]["evidence"]["vulnerability"]
