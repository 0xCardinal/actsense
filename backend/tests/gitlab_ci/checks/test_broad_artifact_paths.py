from rules.gitlab_ci.checks.broad_artifact_paths import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_whole_workspace():
    issues = _issues('build:\n  script: [make]\n  artifacts:\n    paths: [.]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "broad_artifact_paths"
    assert _field(issues[0], 'evidence.paths') == ['.']


def test_flags_untracked():
    issues = _issues('build:\n  script: [make]\n  artifacts:\n    untracked: true\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "broad_artifact_paths"
    assert _field(issues[0], 'evidence.paths') == ['untracked: true']


def test_ignores_explicit_paths():
    issues = _issues('build:\n  script: [make]\n  artifacts:\n    paths: [dist/app.tar.gz]\n')
    assert len(issues) == 0
