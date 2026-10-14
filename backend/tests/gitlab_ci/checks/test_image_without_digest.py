from rules.gitlab_ci.checks.image_without_digest import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_tagged_image_in_deploy_job():
    issues = _issues('deploy:\n  environment: production\n  image: alpine:3.20\n  script: [./deploy.sh]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "image_without_digest"
    assert _field(issues[0], 'evidence.image') == 'alpine:3.20'


def test_flags_release_job_by_name():
    issues = _issues('release-npm:\n  image: node:20\n  script: [npm publish]\n')
    assert len(issues) == 1


def test_ignores_digest_and_build_jobs():
    issues = _issues('deploy:\n  environment: production\n  image: alpine:3.20@sha256:aaaa\n  script: [./deploy.sh]\nbuild:\n  image: node:20\n  script: [make]\n')
    assert len(issues) == 0
