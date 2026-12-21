from rules.gitlab_ci.checks.deploy_without_resource_group import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_missing_resource_group():
    issues = _issues('deploy:\n  environment: production\n  script: [./deploy.sh]\n')
    assert len(issues) == 1


def test_ignores_resource_group_and_review_apps():
    issues = _issues('deploy:\n  environment: production\n  resource_group: production\n  script: [./deploy.sh]\nreview:\n  environment: review/$CI_COMMIT_REF_SLUG\n  script: [./review.sh]\n')
    assert len(issues) == 0
