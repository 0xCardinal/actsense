from rules.gitlab_ci.checks.docker_socket_exposed import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_docker_host_socket():
    issues = _issues('build:\n  variables:\n    DOCKER_HOST: unix:///var/run/docker.sock\n  script: [docker build .]\n')
    assert len(issues) == 1


def test_flags_socket_in_script():
    issues = _issues('build:\n  script:\n    - docker -H unix:///var/run/docker.sock ps\n')
    assert len(issues) == 1


def test_ignores_dind_over_tcp():
    issues = _issues('build:\n  variables:\n    DOCKER_HOST: tcp://docker:2376\n  script: [docker build .]\n')
    assert len(issues) == 0
