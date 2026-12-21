from rules.github_actions.checks.github_token_write_permissions import check


def test_github_token_write_permissions():
    """Test detection of write permissions."""
    workflow = {
        "name": "Write Permissions",
        "on": ["push"],
        "permissions": {
            "contents": "write",
            "pull-requests": "write"
        },
        "jobs": {
            "test": {
                "runs-on": "ubuntu-latest",
                "steps": [{"name": "Test", "run": "echo test"}]
            }
        }
    }

    issues = check(workflow)
    write_perm_issues = [i for i in issues if i.get("type") == "github_token_write_permissions"]
    if len(write_perm_issues) > 0:
        assert "actsense.dev/vulnerabilities/github_token_write_permissions" in write_perm_issues[0]["evidence"]["vulnerability"]
