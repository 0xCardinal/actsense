from rules.gitlab_ci.checks.registry_password_on_command_line import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_docker_login_password_flag():
    issues = _issues('build:\n  script:\n    - docker login -u "$CI_REGISTRY_USER" -p "$CI_REGISTRY_PASSWORD" $CI_REGISTRY\n')
    assert len(issues) == 1


def test_redacts_the_password():
    issues = _issues('build:\n  script:\n    - docker login -u u --password=hunter2 r.example.com\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "registry_password_on_command_line"
    assert _field(issues[0], 'evidence.command') == 'docker login -u u --password=*** r.example.com'


def test_ignores_password_stdin():
    issues = _issues('build:\n  script:\n    - echo "$CI_REGISTRY_PASSWORD" | docker login -u "$CI_REGISTRY_USER" --password-stdin $CI_REGISTRY\n')
    assert len(issues) == 0
