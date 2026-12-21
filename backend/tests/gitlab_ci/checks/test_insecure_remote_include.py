from rules.gitlab_ci.checks.insecure_remote_include import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_http_include():
    issues = _issues('include:\n  - remote: http://example.com/ci.yml\nbuild:\n  script: [make]\n')
    assert len(issues) == 1


def test_ignores_https_include():
    issues = _issues('include:\n  - remote: https://example.com/ci.yml\nbuild:\n  script: [make]\n')
    assert len(issues) == 0
