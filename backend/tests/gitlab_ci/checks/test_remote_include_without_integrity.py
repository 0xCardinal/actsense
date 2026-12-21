from rules.gitlab_ci.checks.remote_include_without_integrity import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_remote_without_integrity():
    issues = _issues('include:\n  - remote: https://example.com/ci.yml\nbuild:\n  script: [make]\n')
    assert len(issues) == 1


def test_flags_bare_url_include():
    issues = _issues('include: https://example.com/ci.yml\nbuild:\n  script: [make]\n')
    assert len(issues) == 1


def test_ignores_integrity_pinned_remote():
    issues = _issues('include:\n  - remote: https://example.com/ci.yml\n    integrity: sha256-L3/GAoKaw0Arw6hDCKeKQlV1QPEgHYxGBHsH4zG1IY8=\nbuild:\n  script: [make]\n')
    assert len(issues) == 0
