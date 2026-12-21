from rules.gitlab_ci.checks.unpinned_repository_clone import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_clone_without_checkout():
    issues = _issues('build:\n  script:\n    - git clone https://github.com/x/tools && ./tools/run.sh\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "unpinned_repository_clone"
    assert _field(issues[0], 'evidence.repositories') == ['https://github.com/x/tools']


def test_ignores_clone_pinned_to_sha():
    issues = _issues('build:\n  script:\n    - git clone https://github.com/x/tools\n    - git -C tools checkout 0123456789abcdef0123456789abcdef01234567\n')
    assert len(issues) == 0
