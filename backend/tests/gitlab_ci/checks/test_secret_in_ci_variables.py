from rules.gitlab_ci.checks.secret_in_ci_variables import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_literal_password():
    issues = _issues('variables:\n  DB_PASSWORD: hunter2hunter2\nbuild:\n  script: [make]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "secret_in_ci_variables"
    assert _field(issues[0], 'variable') == 'DB_PASSWORD'


def test_ignores_references_and_placeholders():
    issues = _issues('variables:\n  DB_PASSWORD: $DB_PASS\n  API_TOKEN: changeme\n  TOKEN_URL: https://auth.example.com/token\nbuild:\n  script: [make]\n')
    assert len(issues) == 0
