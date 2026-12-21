from rules.gitlab_ci.checks.unpinned_python_packages import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_unpinned_install():
    issues = _issues('build:\n  script:\n    - pip install requests flask==2.0\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "unpinned_python_packages"
    assert _field(issues[0], 'evidence.packages') == ['requests']


def test_ignores_pinned_and_requirements():
    issues = _issues('build:\n  script:\n    - pip install -r requirements.txt requests==2.32.3\n')
    assert len(issues) == 0
