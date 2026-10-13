from rules.github_actions.checks.malicious_base64_decode import check


def test_malicious_base64_decode(workflow_with_base64_decode):
    """Test detection of base64 decode execution."""
    issues = check(workflow_with_base64_decode)

    base64_issues = [i for i in issues if i.get("type") == "malicious_base64_decode"]
    assert len(base64_issues) > 0
    assert "actsense.dev/vulnerabilities/malicious_base64_decode" in base64_issues[0]["evidence"]["vulnerability"]
