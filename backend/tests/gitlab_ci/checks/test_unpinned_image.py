from rules.gitlab_ci.checks.unpinned_image import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_latest_and_untagged():
    issues = _issues('build:\n  image: node:latest\n  services: [postgres]\n  script: [make]\n')
    assert len(issues) == 2


def test_flags_default_image():
    issues = _issues('default:\n  image: python\nbuild:\n  script: [make]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "unpinned_image"
    assert _field(issues[0], 'job') == 'build'


def test_ignores_tags_digests_and_variables():
    issues = _issues('build:\n  image: node:20.11\n  services: [postgres@sha256:aaaa, $IMAGE]\n  script: [make]\n')
    assert len(issues) == 0


def test_ignores_registry_port():
    issues = _issues('build:\n  image: registry.example.com:5000/team/app:1.2\n  script: [make]\n')
    assert len(issues) == 0
