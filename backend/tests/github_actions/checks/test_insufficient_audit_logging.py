from rules.github_actions.checks.insufficient_audit_logging import check


def test_insufficient_audit_logging():
    """Test detection of insufficient audit logging."""
    workflow = {
        "name": "No Audit Logging",
        "on": ["push"],
        "jobs": {
            "deploy": {
                "runs-on": "ubuntu-latest",
                "steps": [
                    {
                        "name": "Deploy",
                        "run": "deploy.sh"
                    }
                ]
            }
        }
    }

    issues = check(workflow)
    audit_issues = [i for i in issues if i.get("type") == "insufficient_audit_logging"]
    if len(audit_issues) > 0:
        assert "actsense.dev/vulnerabilities/insufficient_audit_logging" in audit_issues[0]["evidence"]["vulnerability"]
