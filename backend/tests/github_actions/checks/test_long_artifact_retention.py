from rules.github_actions.checks.long_artifact_retention import check


def _wf(retention):
    return {"jobs": {"j": {"steps": [{"uses": "actions/upload-artifact@v4", "with": {"retention-days": retention}}]}}}


def test_flags_retention_over_90_days():
    issues = check(_wf(120))
    assert len(issues) == 1
    assert issues[0]["type"] == "long_artifact_retention"
    assert issues[0]["retention-days"] == 120


def test_ignores_90_days_or_less():
    assert check(_wf(90)) == []


def test_ignores_runtime_expressions():
    assert check(_wf("${{ inputs.days }}")) == []
