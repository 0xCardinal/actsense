from rules.gitlab_ci.checks.docker_in_docker_service import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_dind_service():
    issues = _issues('build:\n  services: [docker:24-dind]\n  script: [docker build .]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "docker_in_docker_service"
    assert _field(issues[0], 'evidence.service') == 'docker:24-dind'


def test_flags_dind_from_default():
    issues = _issues('default:\n  services:\n    - name: docker:dind\nbuild:\n  script: [docker build .]\n')
    assert len(issues) == 1


def test_ignores_other_services():
    issues = _issues('test:\n  services: [postgres:16]\n  script: [make test]\n')
    assert len(issues) == 0
