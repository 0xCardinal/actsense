from rules.gitlab_ci.checks.secret_in_dotenv_report import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_token_written_to_dotenv():
    issues = _issues('build:\n  script:\n    - echo "TOKEN=$DEPLOY_TOKEN" >> build.env\n  artifacts:\n    reports:\n      dotenv: build.env\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "secret_in_dotenv_report"
    assert _field(issues[0], 'evidence.variables') == ['DEPLOY_TOKEN']


def test_ignores_non_secret_values():
    issues = _issues('build:\n  script:\n    - echo "VERSION=$CI_COMMIT_SHORT_SHA" >> build.env\n  artifacts:\n    reports:\n      dotenv: build.env\n')
    assert len(issues) == 0
