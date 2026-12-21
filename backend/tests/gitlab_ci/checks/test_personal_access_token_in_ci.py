from rules.gitlab_ci.checks.personal_access_token_in_ci import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_private_token_header():
    issues = _issues('release:\n  script:\n    - \'curl -H "PRIVATE-TOKEN: $GITLAB_TOKEN" https://gitlab.example.com/api/v4/projects\'\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "personal_access_token_in_ci"
    assert _field(issues[0], 'evidence.variables') == ['GITLAB_TOKEN']


def test_flags_oauth2_clone_with_stored_token():
    issues = _issues('build:\n  script:\n    - git clone https://oauth2:${BOT_TOKEN}@gitlab.example.com/g/p.git\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "personal_access_token_in_ci"
    assert _field(issues[0], 'evidence.variables') == ['BOT_TOKEN']


def test_ignores_job_token():
    issues = _issues('build:\n  script:\n    - \'curl -H "JOB-TOKEN: $CI_JOB_TOKEN" https://gitlab.example.com/api/v4/projects\'\n    - git clone https://gitlab-ci-token:${CI_JOB_TOKEN}@gitlab.example.com/g/p.git\n')
    assert len(issues) == 0
