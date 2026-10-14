from rules.gitlab_ci.checks.unvalidated_pipeline_input import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_free_form_string_input():
    issues = _issues('spec:\n  inputs:\n    target: {}\n---\nbuild:\n  script: [make]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "unvalidated_pipeline_input"
    assert _field(issues[0], 'input') == 'target'


def test_ignores_inputs_with_options_regex_or_type():
    issues = _issues('spec:\n  inputs:\n    env:\n      options: [staging, production]\n    version:\n      regex: ^v\\d+$\n    debug:\n      type: boolean\n---\nbuild:\n  script: [make]\n')
    assert len(issues) == 0
