from rules.gitlab_ci.checks.unpinned_component import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_latest():
    issues = _issues('include:\n  - component: gitlab.com/acme/build/build@~latest\nbuild:\n  script: [make]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "unpinned_component"
    assert _field(issues[0], 'evidence.version') == '~latest'


def test_flags_branch_and_partial_version():
    issues = _issues('include:\n  - component: gitlab.com/acme/build/build@main\n  - component: gitlab.com/acme/lint/lint@1.2\nbuild:\n  script: [make]\n')
    assert len(issues) == 2


def test_ignores_release_and_sha():
    issues = _issues('include:\n  - component: gitlab.com/acme/build/build@1.2.3\n  - component: gitlab.com/acme/lint/lint@0123456789abcdef0123456789abcdef01234567\nbuild:\n  script: [make]\n')
    assert len(issues) == 0
