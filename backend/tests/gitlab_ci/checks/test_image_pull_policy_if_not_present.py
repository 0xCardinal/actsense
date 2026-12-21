from rules.gitlab_ci.checks.image_pull_policy_if_not_present import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_if_not_present():
    issues = _issues('build:\n  image:\n    name: node:20\n    pull_policy: if-not-present\n  script: [make]\n')
    assert len(issues) == 1


def test_flags_never_in_policy_list():
    issues = _issues('build:\n  services:\n    - name: postgres:16\n      pull_policy: [never]\n  script: [make]\n')
    assert len(issues) == 1


def test_ignores_always():
    issues = _issues('build:\n  image:\n    name: node:20\n    pull_policy: always\n  script: [make]\n')
    assert len(issues) == 0
