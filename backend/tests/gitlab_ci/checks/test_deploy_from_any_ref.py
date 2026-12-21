from rules.gitlab_ci.checks.deploy_from_any_ref import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_unrestricted_production_deploy():
    issues = _issues('deploy:\n  environment: production\n  script: [./deploy.sh]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "deploy_from_any_ref"
    assert _field(issues[0], 'evidence.merge_request_pipelines') is False


def test_flags_deploy_in_merge_requests():
    issues = _issues('deploy:\n  environment:\n    name: prod\n  rules:\n    - if: $CI_PIPELINE_SOURCE == "merge_request_event"\n  script: [./deploy.sh]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "deploy_from_any_ref"
    assert _field(issues[0], 'evidence.merge_request_pipelines') is True


def test_ignores_default_branch_only():
    issues = _issues('deploy:\n  environment: production\n  rules:\n    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\n    - when: never\n  script: [./deploy.sh]\n')
    assert len(issues) == 0


def test_ignores_only_main():
    issues = _issues('deploy:\n  environment: production\n  only: [main]\n  script: [./deploy.sh]\n')
    assert len(issues) == 0


def test_ignores_non_production():
    issues = _issues('deploy:\n  environment: staging\n  script: [./deploy.sh]\n')
    assert len(issues) == 0
