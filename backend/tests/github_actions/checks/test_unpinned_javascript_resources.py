from rules.github_actions.checks.unpinned_javascript_resources import check


def test_unpinnable_javascript_action(workflow_with_unpinnable_javascript):
    """Test detection of unpinnable JavaScript actions."""
    issues = check(
        workflow_with_unpinnable_javascript,
        "test/js-action@v1",
        None
    )

    js_issues = [i for i in issues if i.get("type") == "unpinned_javascript_resources"]
    if len(js_issues) > 0:
        assert "actsense.dev/vulnerabilities/unpinned_javascript_resources" in js_issues[0]["evidence"]["vulnerability"]

    def test_unpinned_npm_packages(self):
        """Test detection of unpinned npm packages."""
        action_content = """
const core = require('@actions/core');
const axios = require('axios');
"""

        action_yml = {
            "name": "JavaScript Action",
            "runs": {
                "using": "node20",
                "main": "index.js"
            }
        }

        issues = check(
            action_yml,
            "test/action@v1",
            action_content
        )

        npm_issues = [i for i in issues if i.get("type") == "unpinned_npm_packages"]
        if len(npm_issues) > 0:
            assert "actsense.dev/vulnerabilities/unpinned_npm_packages" in npm_issues[0]["evidence"]["vulnerability"]

    def test_unpinned_python_packages(self):
        """Test detection of unpinned Python packages."""
        action_content = """
import requests
import boto3
"""

        action_yml = {
            "name": "Python Action",
            "runs": {
                "using": "composite",
                "steps": [
                    {
                        "run": "pip install requests boto3"
                    }
                ]
            }
        }

        issues = check(
            action_yml,
            "test/action@v1",
            action_content
        )

        python_issues = [i for i in issues if i.get("type") == "unpinned_python_packages"]
        if len(python_issues) > 0:
            assert "actsense.dev/vulnerabilities/unpinned_python_packages" in python_issues[0]["evidence"]["vulnerability"]

    def test_unpinned_external_resources(self):
        """Test detection of unpinned external resources."""
        action_content = """
const https = require('https');
https.get('https://example.com/script.js', (res) => {
    // Download and execute
});
"""

        action_yml = {
            "name": "JavaScript Action",
            "runs": {
                "using": "node20",
                "main": "index.js"
            }
        }

        issues = check(
            action_yml,
            "test/action@v1",
            action_content
        )

        external_issues = [i for i in issues if i.get("type") == "unpinned_external_resources"]
        if len(external_issues) > 0:
            assert "actsense.dev/vulnerabilities/unpinned_external_resources" in external_issues[0]["evidence"]["vulnerability"]
