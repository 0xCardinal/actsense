from rules.gitlab_ci.checks.untrusted_artifact_to_deploy import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_artifact_from_merge_request_job():
    issues = _issues('build:\n  script: [make]\n  rules:\n    - if: $CI_PIPELINE_SOURCE == "merge_request_event"\n    - if: $CI_COMMIT_BRANCH\ndeploy:\n  environment: production\n  needs: [build]\n  script: [./deploy.sh]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "untrusted_artifact_to_deploy"
    assert _field(issues[0], 'evidence.producers') == ['build']


def test_ignores_default_branch_builds():
    issues = _issues('build:\n  script: [make]\n  rules:\n    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH\ndeploy:\n  environment: production\n  needs: [build]\n  script: [./deploy.sh]\n')
    assert len(issues) == 0
