from rules.gitlab_ci.checks.long_lived_cloud_credentials import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_static_aws_keys():
    issues = _issues('deploy:\n  script:\n    - aws s3 sync dist s3://b --region $AWS_REGION\n    - echo $AWS_SECRET_ACCESS_KEY > /dev/null\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "long_lived_cloud_credentials"
    assert _field(issues[0], 'evidence.providers') == ['AWS']


def test_ignores_jobs_with_id_tokens():
    issues = _issues('deploy:\n  id_tokens:\n    AWS_TOKEN:\n      aud: https://sts.amazonaws.com\n  variables:\n    AWS_ACCESS_KEY_ID: $X\n  script: [deploy]\n')
    assert len(issues) == 0


def test_ignores_jobs_without_cloud_keys():
    issues = _issues('build:\n  script: [make]\n')
    assert len(issues) == 0
