from rules.gitlab_ci.checks.dynamic_environment_without_stop import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_review_app_without_stop():
    issues = _issues('review:\n  environment: review/$CI_COMMIT_REF_SLUG\n  script: [./review.sh]\n')
    assert len(issues) == 1


def test_ignores_auto_stop_and_on_stop():
    issues = _issues('review:\n  environment:\n    name: review/$CI_COMMIT_REF_SLUG\n    auto_stop_in: 1 week\n  script: [./review.sh]\nreview2:\n  environment:\n    name: r2/$CI_COMMIT_REF_SLUG\n    on_stop: stop_r2\n  script: [./review.sh]\n')
    assert len(issues) == 0
