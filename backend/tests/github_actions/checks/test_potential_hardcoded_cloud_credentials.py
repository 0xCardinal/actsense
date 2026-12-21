from rules.github_actions.checks.potential_hardcoded_cloud_credentials import check


def _wf(steps, on="push", **job):
    return {"on": on, "jobs": {"a": {"runs-on": "ubuntu-latest", "steps": steps, **job}}}


def _types(issues):
    return [i["type"] for i in issues]


def test_aws_configure_with_variable_is_not_hardcoded():
    wf = _wf([{"run": 'aws configure set aws_access_key_id "$KEY"'}])
    assert "potential_hardcoded_cloud_credentials" not in _types(check(wf))


def test_literal_access_key_is_hardcoded():
    wf = _wf([{"run": "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"}])
    assert "potential_hardcoded_cloud_credentials" in _types(check(wf))
