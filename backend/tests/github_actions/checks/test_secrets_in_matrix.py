from rules.github_actions.checks.secrets_in_matrix import check


def test_secrets_in_matrix(workflow_with_secrets_in_matrix):
    """Test detection of secrets in matrix."""
    issues = check(workflow_with_secrets_in_matrix)

    matrix_secret_issues = [i for i in issues if i.get("type") == "secrets_in_matrix"]
    assert len(matrix_secret_issues) > 0
    assert "actsense.dev/vulnerabilities/secrets_in_matrix" in matrix_secret_issues[0]["evidence"]["vulnerability"]


def test_flags_workflow_with_secrets_in_matrix(workflow_with_secrets_in_matrix):
    issues = check(workflow_with_secrets_in_matrix)
    matrix_issues = [i for i in issues if i.get("type") == "secrets_in_matrix"]
    assert len(matrix_issues) > 0
