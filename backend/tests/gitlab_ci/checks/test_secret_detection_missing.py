from rules.gitlab_ci.checks.secret_detection_missing import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_pipeline_without_scanner():
    issues = _issues('build:\n  script: [make]\n')
    assert len(issues) == 1


def test_ignores_template_include():
    issues = _issues('include:\n  - template: Jobs/Secret-Detection.gitlab-ci.yml\nbuild:\n  script: [make]\n')
    assert len(issues) == 0


def test_ignores_custom_scanner_job():
    issues = _issues('gitleaks:\n  script: [gitleaks detect]\n')
    assert len(issues) == 0


def test_ignores_files_without_jobs():
    issues = _issues('variables:\n  A: b\n')
    assert len(issues) == 0
