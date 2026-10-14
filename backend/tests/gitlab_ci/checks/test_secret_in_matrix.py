from rules.gitlab_ci.checks.secret_in_matrix import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_secret_key_in_matrix():
    issues = _issues('test:\n  script: [make]\n  parallel:\n    matrix:\n      - API_TOKEN: [abc]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "secret_in_matrix"
    assert _field(issues[0], 'evidence.matrix_keys') == ['API_TOKEN']


def test_flags_secret_reference_in_value():
    issues = _issues('test:\n  script: [make]\n  parallel:\n    matrix:\n      - CRED: [$PROD_PASSWORD]\n')
    assert len(issues) == 1


def test_ignores_ordinary_dimensions():
    issues = _issues('test:\n  script: [make]\n  parallel:\n    matrix:\n      - OS: [linux, mac]\n')
    assert len(issues) == 0
