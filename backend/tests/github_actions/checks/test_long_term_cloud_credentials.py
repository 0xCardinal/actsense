from rules.github_actions.checks.long_term_cloud_credentials import check


def _wf(steps, on="push", **job):
    return {"on": on, "jobs": {"a": {"runs-on": "ubuntu-latest", "steps": steps, **job}}}


def _types(issues):
    return [i["type"] for i in issues]


def test_long_term_aws_credentials(workflow_with_aws_credentials):
    """Test detection of AWS long-term credentials."""
    issues = check(workflow_with_aws_credentials)

    aws_issues = [i for i in issues if i.get("type") == "long_term_aws_credentials"]
    assert len(aws_issues) > 0
    assert aws_issues[0]["severity"] == "high"
    assert "actsense.dev/vulnerabilities/long_term_cloud_credentials" in aws_issues[0]["evidence"]["vulnerability"]


def test_long_term_azure_credentials():
    """Test detection of Azure long-term credentials."""
    workflow = {
        "name": "Azure Workflow",
        "on": ["push"],
        "jobs": {
            "deploy": {
                "runs-on": "ubuntu-latest",
                "steps": [
                    {
                        "name": "Deploy",
                        "run": "az deploy",
                        "env": {
                            "AZURE_CLIENT_ID": "${{ secrets.AZURE_CLIENT_ID }}",
                            "AZURE_CLIENT_SECRET": "${{ secrets.AZURE_CLIENT_SECRET }}",
                            "AZURE_TENANT_ID": "${{ secrets.AZURE_TENANT_ID }}"
                        }
                    }
                ]
            }
        }
    }

    issues = check(workflow)
    azure_issues = [i for i in issues if i.get("type") == "long_term_azure_credentials"]
    assert len(azure_issues) > 0
    assert "actsense.dev/vulnerabilities/long_term_cloud_credentials" in azure_issues[0]["evidence"]["vulnerability"]


def test_long_term_gcp_credentials():
    """Test detection of GCP long-term credentials."""
    workflow = {
        "name": "GCP Workflow",
        "on": ["push"],
        "jobs": {
            "deploy": {
                "runs-on": "ubuntu-latest",
                "steps": [
                    {
                        "name": "Deploy",
                        "run": "gcloud deploy",
                        "env": {
                            "GOOGLE_APPLICATION_CREDENTIALS": "/path/to/key.json"
                        }
                    }
                ]
            }
        }
    }

    issues = check(workflow)
    gcp_issues = [i for i in issues if i.get("type") == "long_term_gcp_credentials"]
    assert len(gcp_issues) > 0
    assert "actsense.dev/vulnerabilities/long_term_cloud_credentials" in gcp_issues[0]["evidence"]["vulnerability"]


def test_aws_static_keys_via_action_input():
    wf = _wf([{"uses": "aws-actions/configure-aws-credentials@v4",
               "with": {"aws-access-key-id": "${{ secrets.K }}", "aws-secret-access-key": "${{ secrets.S }}"}}])
    assert "long_term_aws_credentials" in _types(check(wf))


def test_aws_keys_in_job_env():
    wf = _wf([{"run": "aws s3 ls"}], env={"AWS_ACCESS_KEY_ID": "${{ secrets.K }}"})
    assert "long_term_aws_credentials" in _types(check(wf))


def test_azure_oidc_is_not_long_term():
    wf = {"jobs": {"a": {"steps": [{"uses": "azure/login@v2",
          "with": {"client-id": "${{ secrets.ID }}", "tenant-id": "${{ secrets.T }}"},
          "env": {"AZURE_CLIENT_ID": "${{ secrets.ID }}", "AZURE_TENANT_ID": "${{ secrets.T }}"}}]}}}
    assert check(wf) == []


def test_reports_each_provider_once_per_step():
    wf = {"jobs": {"a": {"steps": [{"name": "s", "uses": "aws-actions/configure-aws-credentials@v4",
          "with": {"aws-access-key-id": "${{ secrets.K }}"},
          "env": {"AWS_ACCESS_KEY_ID": "${{ secrets.K }}"}}]}}}
    assert [i["type"] for i in check(wf)] == ["long_term_aws_credentials"]
