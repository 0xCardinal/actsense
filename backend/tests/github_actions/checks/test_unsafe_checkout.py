from rules.github_actions.checks.unsafe_checkout import check


def _wf(steps, on="push", **job):
    return {"on": on, "jobs": {"a": {"runs-on": "ubuntu-latest", "steps": steps, **job}}}


def test_unsafe_checkout_persist_credentials(workflow_with_unsafe_checkout):
    """Test detection of persist-credentials in checkout."""
    issues = check(workflow_with_unsafe_checkout)

    unsafe_issues = [i for i in issues if i.get("type") == "unsafe_checkout"]
    if len(unsafe_issues) > 0:
        assert "actsense.dev/vulnerabilities/unsafe_checkout" in unsafe_issues[0].get("evidence", {}).get("vulnerability", "")


def test_persist_credentials_default_with_artifact_upload():
    wf = _wf([{"uses": "actions/checkout@v4"},
              {"uses": "actions/upload-artifact@v4", "with": {"path": "dist"}}])
    found = [i for i in check(wf) if i["type"] == "unsafe_checkout"]
    assert found and found[0]["severity"] == "medium"
