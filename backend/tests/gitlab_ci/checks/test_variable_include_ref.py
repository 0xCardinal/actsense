from rules.gitlab_ci.checks.variable_include_ref import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_include_ref_from_input():
    issues = _issues('include:\n  - project: g/ci\n    ref: $[[ inputs.ref ]]\n    file: /x.yml\nbuild:\n  script: [make]\n')
    assert len(issues) == 1


def test_flags_trigger_branch_from_variable():
    issues = _issues('downstream:\n  trigger:\n    project: g/p\n    branch: $TARGET_BRANCH\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "variable_include_ref"
    assert _field(issues[0], 'job') == 'downstream'


def test_ignores_fixed_refs():
    issues = _issues('include:\n  - project: g/ci\n    ref: 0123456789abcdef0123456789abcdef01234567\n    file: /x.yml\nbuild:\n  script: [make]\n')
    assert len(issues) == 0
