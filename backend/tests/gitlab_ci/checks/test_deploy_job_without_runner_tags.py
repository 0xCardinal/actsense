from rules.gitlab_ci.checks.deploy_job_without_runner_tags import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_untagged_deploy():
    issues = _issues('deploy:\n  environment: production\n  script: [./deploy.sh]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "deploy_job_without_runner_tags"
    assert _field(issues[0], 'evidence.environment') == 'production'


def test_ignores_tagged_deploy_and_stop_jobs():
    issues = _issues('deploy:\n  environment: production\n  tags: [prod-runner]\n  script: [./deploy.sh]\nstop:\n  environment:\n    name: review\n    action: stop\n  script: [./stop.sh]\n')
    assert len(issues) == 0
