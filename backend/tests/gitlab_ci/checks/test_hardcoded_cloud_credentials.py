from rules.gitlab_ci.checks.hardcoded_cloud_credentials import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_aws_key_in_variables():
    issues = _issues('variables:\n  AWS_ACCESS_KEY_ID: AKIAABCDEFGHIJKLMNOP\nbuild:\n  script: [make]\n')
    assert len(issues) == 1


def test_flags_literal_secret_variable():
    issues = _issues('build:\n  variables:\n    AWS_SECRET_ACCESS_KEY: wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY\n  script: [make]\n')
    assert len(issues) == 1


def test_flags_key_in_script():
    issues = _issues('build:\n  script:\n    - aws configure set aws_access_key_id AKIAABCDEFGHIJKLMNOP\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "hardcoded_cloud_credentials"
    assert _field(issues[0], 'job') == 'build'


def test_ignores_variable_references():
    issues = _issues('build:\n  variables:\n    AWS_SECRET_ACCESS_KEY: $AWS_SECRET\n  script: [make]\n')
    assert len(issues) == 0
