from rules.gitlab_ci.checks.hardcoded_secret import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_trigger_token():
    issues = _issues('variables:\n  T: glptt-' + '01234567' * 5 + '\nbuild:\n  script: [make]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "hardcoded_secret"
    assert _field(issues[0], 'evidence.credential_type') == 'GitLab pipeline trigger token'


def test_flags_personal_access_token_in_script():
    issues = _issues('build:\n  script:\n    - \'curl -H "PRIVATE-TOKEN: glpat-abcdefghij0123456789" https://gitlab.example.com\'\n')
    assert len(issues) == 1


def test_ignores_variable_references():
    issues = _issues('build:\n  script:\n    - \'curl -H "PRIVATE-TOKEN: $TOKEN" https://gitlab.example.com\'\n')
    assert len(issues) == 0
