from rules.github_actions.checks.public_repo_self_hosted_secrets import check


def test_public_repo_self_hosted_secrets(workflow_with_public_repo_self_hosted):
    """Test detection of secrets in public repo with self-hosted runner."""
    issues = check(workflow_with_public_repo_self_hosted, is_public_repo=True)

    secret_issues = [i for i in issues if i.get("type") == "public_repo_self_hosted_secrets"]
    assert len(secret_issues) > 0
    assert "actsense.dev/vulnerabilities/public_repo_self_hosted_secrets" in secret_issues[0]["evidence"]["vulnerability"]
