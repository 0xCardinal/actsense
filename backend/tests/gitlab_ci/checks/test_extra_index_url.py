from rules.gitlab_ci.checks.extra_index_url import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_extra_index_url():
    issues = _issues('build:\n  script:\n    - pip install internal-lib --extra-index-url https://pypi.internal/simple\n')
    assert len(issues) == 1


def test_flags_environment_variable():
    issues = _issues('build:\n  variables:\n    PIP_EXTRA_INDEX_URL: https://pypi.internal/simple\n  script: [pip install x==1]\n')
    assert len(issues) == 1


def test_ignores_single_index():
    issues = _issues('build:\n  script:\n    - pip install internal-lib==1.0 --index-url https://pypi.internal/simple\n')
    assert len(issues) == 0
