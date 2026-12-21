from rules.gitlab_ci.checks.critical_job_allows_failure import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_deploy_job():
    issues = _issues('deploy:\n  environment: production\n  allow_failure: true\n  script: [./deploy.sh]\n')
    assert len(issues) == 1


def test_flags_scanner_with_exit_codes():
    issues = _issues('secret_detection:\n  allow_failure:\n    exit_codes: [1]\n  script: [scan]\n')
    assert len(issues) == 1


def test_ignores_ordinary_jobs():
    issues = _issues('lint-docs:\n  allow_failure: true\n  script: [vale .]\n')
    assert len(issues) == 0
