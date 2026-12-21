from rules.gitlab_ci.checks.inconsistent_include_versions import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_project_at_two_refs():
    issues = _issues('include:\n  - project: g/ci\n    ref: v1\n    file: /a.yml\n  - project: g/ci\n    ref: v2\n    file: /b.yml\nbuild:\n  script: [make]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "inconsistent_include_versions"
    assert _field(issues[0], 'evidence.versions') == ['v1', 'v2']


def test_ignores_single_version():
    issues = _issues('include:\n  - project: g/ci\n    ref: v1\n    file: /a.yml\n  - project: g/ci\n    ref: v1\n    file: /b.yml\nbuild:\n  script: [make]\n')
    assert len(issues) == 0
