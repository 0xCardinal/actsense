from rules.gitlab_ci.checks.large_parallel_matrix import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_matrix_over_100():
    issues = _issues('test:\n  script: [make]\n  parallel:\n    matrix:\n      - A: [1,2,3,4,5,6,7,8,9,10,11]\n        B: [1,2,3,4,5,6,7,8,9,10]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "large_parallel_matrix"
    assert _field(issues[0], 'combinations') == 110


def test_ignores_small_matrix():
    issues = _issues('test:\n  script: [make]\n  parallel:\n    matrix:\n      - OS: [linux, mac]\n        V: [1, 2]\n')
    assert len(issues) == 0
