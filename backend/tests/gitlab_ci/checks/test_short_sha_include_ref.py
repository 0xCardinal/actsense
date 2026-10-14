from rules.gitlab_ci.checks.short_sha_include_ref import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_short_sha():
    issues = _issues('include:\n  - project: g/ci\n    ref: abc1234\n    file: /x.yml\nbuild:\n  script: [make]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "short_sha_include_ref"
    assert _field(issues[0], 'evidence.ref') == 'abc1234'


def test_ignores_full_sha_and_branches():
    issues = _issues('include:\n  - project: g/ci\n    ref: 0123456789abcdef0123456789abcdef01234567\n    file: /x.yml\n  - project: g/ci\n    ref: main\n    file: /y.yml\nbuild:\n  script: [make]\n')
    assert len(issues) == 0
