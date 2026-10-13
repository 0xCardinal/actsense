from rules.github_actions.checks.unpinned_npm_packages import check
from rules.github_actions.checks.unpinned_npm_packages import check_composite


def test_workflow_unpinned_npm_packages():
    """Test detection of unpinned npm packages in workflow run steps."""
    workflow = {
        "jobs": {
            "build": {
                "runs-on": "ubuntu-latest",
                "steps": [
                    {"name": "Install JS deps", "run": "npm install lodash express axios"}
                ],
            }
        }
    }

    issues = check(workflow)

    npm_issues = [i for i in issues if i.get("type") == "unpinned_npm_packages"]
    assert len(npm_issues) == 1
    assert npm_issues[0]["evidence"]["packages"] == ["lodash", "express", "axios"]
    assert "actsense.dev/vulnerabilities/unpinned_npm_packages" in npm_issues[0]["evidence"]["vulnerability"]


def test_pinned_installs_are_not_flagged():
    wf = {"jobs": {"build": {"steps": [{"run": "npm install lodash@4.17.21 @actions/core@1.10.1"}]}}}
    assert check(wf) == []


def test_composite_action_issues_include_packages():
    action = {"runs": {"using": "composite", "steps": [{"run": "npm install lodash @actions/core"}]}}
    issues = check_composite(action, "test/action@v1")
    assert len(issues) == 1 and issues[0]["evidence"]["packages"] == ['lodash', '@actions/core']
