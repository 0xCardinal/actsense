from rules.github_actions.checks.unpinned_python_packages import check
from rules.github_actions.checks.unpinned_python_packages import check_composite


def test_workflow_unpinned_python_packages():
    """Test detection of unpinned Python packages in workflow run steps."""
    workflow = {
        "jobs": {
            "build": {
                "runs-on": "ubuntu-latest",
                "steps": [
                    {"name": "Install Python deps", "run": "pip install requests pyyaml boto3"}
                ],
            }
        }
    }

    issues = check(workflow)

    python_issues = [i for i in issues if i.get("type") == "unpinned_python_packages"]
    assert len(python_issues) == 1
    assert python_issues[0]["evidence"]["packages"] == ["requests", "pyyaml", "boto3"]
    assert "actsense.dev/vulnerabilities/unpinned_python_packages" in python_issues[0]["evidence"]["vulnerability"]


def test_pinned_installs_are_not_flagged():
    wf = {"jobs": {"build": {"steps": [{"run": "python -m pip install requests==2.32.3 pyyaml==6.0.2"}]}}}
    assert check(wf) == []


def test_composite_action_issues_include_packages():
    action = {"runs": {"using": "composite", "steps": [{"run": "python -m pip install requests pyyaml"}]}}
    issues = check_composite(action, "test/action@v1")
    assert len(issues) == 1 and issues[0]["evidence"]["packages"] == ['requests', 'pyyaml']
