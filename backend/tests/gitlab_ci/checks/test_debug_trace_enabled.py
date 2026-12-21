from rules.gitlab_ci.checks.debug_trace_enabled import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_debug_trace():
    issues = _issues('variables:\n  CI_DEBUG_TRACE: "true"\nbuild:\n  script: [make]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "debug_trace_enabled"
    assert _field(issues[0], 'evidence.variable') == 'CI_DEBUG_TRACE'


def test_flags_debug_services_on_job():
    issues = _issues('build:\n  variables:\n    CI_DEBUG_SERVICES: "true"\n  script: [make]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "debug_trace_enabled"
    assert _field(issues[0], 'job') == 'build'


def test_ignores_disabled_tracing():
    issues = _issues('variables:\n  CI_DEBUG_TRACE: "false"\nbuild:\n  script: [make]\n')
    assert len(issues) == 0
