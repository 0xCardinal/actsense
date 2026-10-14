from rules.gitlab_ci.checks.unpinned_npm_packages import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_unpinned_install():
    issues = _issues('build:\n  script:\n    - npm install lodash @scope/pkg\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "unpinned_npm_packages"
    assert _field(issues[0], 'evidence.packages') == ['lodash', '@scope/pkg']


def test_ignores_exact_versions_and_ci():
    issues = _issues('build:\n  script:\n    - npm ci\n    - npm install lodash@4.17.21\n')
    assert len(issues) == 0
