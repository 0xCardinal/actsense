from rules.gitlab_ci.checks.long_artifact_expiry import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_never():
    issues = _issues('build:\n  script: [make]\n  artifacts:\n    paths: [dist/]\n    expire_in: never\n')
    assert len(issues) == 1


def test_flags_six_months():
    issues = _issues('build:\n  script: [make]\n  artifacts:\n    paths: [dist/]\n    expire_in: 6 mos\n')
    assert len(issues) == 1


def test_ignores_short_expiry():
    issues = _issues('build:\n  script: [make]\n  artifacts:\n    paths: [dist/]\n    expire_in: 1 week\n')
    assert len(issues) == 0
