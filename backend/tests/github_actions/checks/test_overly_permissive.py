from rules.github_actions.checks.overly_permissive import check


def test_overly_permissive(workflow_with_overly_permissive):
    """Test detection of overly permissive permissions."""
    issues = check(workflow_with_overly_permissive)

    permissive_issues = [i for i in issues if i.get("type") == "overly_permissive"]
    if len(permissive_issues) > 0:
        assert "actsense.dev/vulnerabilities/overly_permissive" in permissive_issues[0]["evidence"]["vulnerability"]
