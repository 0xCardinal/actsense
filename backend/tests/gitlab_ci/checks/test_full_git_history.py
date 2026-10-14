from rules.gitlab_ci.checks.full_git_history import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_global_depth_zero():
    issues = _issues('variables:\n  GIT_DEPTH: 0\nbuild:\n  script: [make]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "full_git_history"
    assert _field(issues[0], 'job') is None


def test_flags_job_depth_zero():
    issues = _issues('build:\n  variables:\n    GIT_DEPTH: "0"\n  script: [make]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "full_git_history"
    assert _field(issues[0], 'job') == 'build'


def test_ignores_shallow_clone():
    issues = _issues('variables:\n  GIT_DEPTH: 10\nbuild:\n  script: [make]\n')
    assert len(issues) == 0
