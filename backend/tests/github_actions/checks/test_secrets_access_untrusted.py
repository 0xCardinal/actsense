from rules.github_actions.checks.secrets_access_untrusted import check


def test_secrets_access_untrusted(workflow_with_secrets_to_untrusted):
    """Test detection of secrets passed to untrusted actions."""
    issues = check(workflow_with_secrets_to_untrusted)

    untrusted_issues = [i for i in issues if i.get("type") == "secrets_access_untrusted"]
    assert len(untrusted_issues) > 0
    assert "actsense.dev/vulnerabilities/secrets_access_untrusted" in untrusted_issues[0]["evidence"]["vulnerability"]


def test_flags_workflow_with_secrets_to_untrusted(workflow_with_secrets_to_untrusted):
    issues = check(workflow_with_secrets_to_untrusted)
    untrusted_issues = [i for i in issues if i.get("type") == "secrets_access_untrusted"]
    assert len(untrusted_issues) > 0


def test_local_action_with_secret_is_not_untrusted():
    wf = {"jobs": {"a": {"steps": [{"uses": "./.github/actions/deploy", "with": {"token": "${{ secrets.T }}"}}]}}}
    assert check(wf) == []


def test_trusted_publisher_is_not_untrusted():
    wf = {"jobs": {"a": {"steps": [{"uses": "actions/checkout@v4", "with": {"token": "${{ secrets.T }}"}}]}}}
    assert check(wf) == []
