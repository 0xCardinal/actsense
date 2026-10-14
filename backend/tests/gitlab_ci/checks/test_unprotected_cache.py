from rules.gitlab_ci.checks.unprotected_cache import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_unprotect():
    issues = _issues('build:\n  script: [make]\n  cache:\n    key: deps\n    unprotect: true\n    paths: [node_modules/]\n')
    assert len(issues) == 1


def test_flags_unprotect_in_cache_list():
    issues = _issues('build:\n  script: [make]\n  cache:\n    - key: a\n      paths: [a/]\n    - key: b\n      unprotect: true\n      paths: [b/]\n')
    assert len(issues) == 1


def test_ignores_default_cache():
    issues = _issues('build:\n  script: [make]\n  cache:\n    key: deps\n    paths: [node_modules/]\n')
    assert len(issues) == 0
