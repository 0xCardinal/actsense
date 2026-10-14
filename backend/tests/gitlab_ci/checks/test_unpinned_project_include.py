from rules.gitlab_ci.checks.unpinned_project_include import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_branch_ref():
    issues = _issues('include:\n  - project: g/ci\n    ref: main\n    file: /x.yml\nbuild:\n  script: [make]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "unpinned_project_include"
    assert _field(issues[0], 'severity') == 'high'


def test_flags_missing_ref():
    issues = _issues('include:\n  - project: g/ci\n    file: /x.yml\nbuild:\n  script: [make]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "unpinned_project_include"
    assert _field(issues[0], 'evidence.ref') is None


def test_tag_ref_is_medium():
    issues = _issues('include:\n  - project: g/ci\n    ref: v1.2.0\n    file: /x.yml\nbuild:\n  script: [make]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "unpinned_project_include"
    assert _field(issues[0], 'severity') == 'medium'


def test_ignores_full_sha():
    issues = _issues('include:\n  - project: g/ci\n    ref: 0123456789abcdef0123456789abcdef01234567\n    file: /x.yml\nbuild:\n  script: [make]\n')
    assert len(issues) == 0
