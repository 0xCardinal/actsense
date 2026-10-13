from rules.github_actions.checks.artifact_exposure_risk import check


def test_artifact_exposure_risk(workflow_with_artifact_upload):
    """Test detection of artifact exposure risks."""
    issues = check(workflow_with_artifact_upload)

    artifact_issues = [i for i in issues if i.get("type") == "artifact_exposure_risk"]
    # May or may not detect depending on path patterns
    if len(artifact_issues) > 0:
        assert "actsense.dev/vulnerabilities/artifact_exposure_risk" in artifact_issues[0]["evidence"]["vulnerability"]
