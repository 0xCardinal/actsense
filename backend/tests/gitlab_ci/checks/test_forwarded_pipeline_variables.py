from rules.gitlab_ci.checks.forwarded_pipeline_variables import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_pipeline_variables_forwarding():
    issues = _issues('downstream:\n  trigger:\n    project: g/p\n    forward:\n      pipeline_variables: true\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "forwarded_pipeline_variables"
    assert _field(issues[0], 'evidence.downstream') == 'g/p'


def test_ignores_default_forwarding():
    issues = _issues('downstream:\n  trigger:\n    project: g/p\n')
    assert len(issues) == 0
