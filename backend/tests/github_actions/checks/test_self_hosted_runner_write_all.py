from rules.github_actions.checks.self_hosted_runner_write_all import check


def test_self_hosted_runner_write_all():
    """Test detection of self-hosted runner with write-all permissions."""
    workflow = {
        "name": "Self-hosted Write All",
        "on": ["push"],
        "jobs": {
            "test": {
                "runs-on": "self-hosted",
                "permissions": "write-all",
                "steps": [{"name": "Test", "run": "echo test"}]
            }
        }
    }

    issues = check(workflow)
    write_all_issues = [i for i in issues if i.get("type") == "self_hosted_runner_write_all"]
    assert len(write_all_issues) > 0
    assert "actsense.dev/vulnerabilities/self_hosted_runner_write_all" in write_all_issues[0]["evidence"]["vulnerability"]
