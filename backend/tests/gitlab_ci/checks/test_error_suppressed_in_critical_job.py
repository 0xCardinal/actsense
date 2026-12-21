from rules.gitlab_ci.checks.error_suppressed_in_critical_job import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_or_true_in_deploy():
    issues = _issues('deploy:\n  environment: production\n  script:\n    - ./deploy.sh || true\n')
    assert len(issues) == 1


def test_flags_set_plus_e_in_scanner():
    issues = _issues('dependency_scanning:\n  script:\n    - set +e\n    - scan\n')
    assert len(issues) == 1


def test_ignores_ordinary_jobs():
    issues = _issues('cleanup:\n  script:\n    - rm -rf tmp || true\n')
    assert len(issues) == 0
