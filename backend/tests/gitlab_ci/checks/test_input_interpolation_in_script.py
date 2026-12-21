from rules.gitlab_ci.checks.input_interpolation_in_script import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_input_in_script():
    issues = _issues('spec:\n  inputs:\n    target: {}\n---\nbuild:\n  script:\n    - make $[[ inputs.target ]]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "input_interpolation_in_script"
    assert _field(issues[0], 'evidence.inputs') == ['target']


def test_ignores_input_passed_through_variable():
    issues = _issues('build:\n  variables:\n    TARGET: $[[ inputs.target ]]\n  script:\n    - make "$TARGET"\n')
    assert len(issues) == 0
