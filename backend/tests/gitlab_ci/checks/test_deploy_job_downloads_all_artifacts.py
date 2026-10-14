from rules.gitlab_ci.checks.deploy_job_downloads_all_artifacts import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_deploy_without_needs():
    issues = _issues('deploy:\n  environment: production\n  script: [./deploy.sh]\n')
    assert len(issues) == 1


def test_ignores_explicit_dependencies():
    issues = _issues('deploy:\n  environment: production\n  dependencies: [build]\n  script: [./deploy.sh]\nstaging:\n  environment: staging\n  needs: []\n  script: [./deploy.sh]\n')
    assert len(issues) == 0
