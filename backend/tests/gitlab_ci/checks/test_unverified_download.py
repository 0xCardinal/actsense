from rules.gitlab_ci.checks.unverified_download import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_download_then_execute():
    issues = _issues('build:\n  script:\n    - curl -o tool https://example.com/tool\n    - chmod +x tool\n')
    assert len(issues) == 1


def test_ignores_verified_download():
    issues = _issues('build:\n  script:\n    - curl -o tool https://example.com/tool\n    - echo "abc  tool" | sha256sum -c -\n    - chmod +x tool\n')
    assert len(issues) == 0


def test_ignores_download_without_use():
    issues = _issues('build:\n  script:\n    - curl -o report.json https://example.com/report.json\n')
    assert len(issues) == 0
