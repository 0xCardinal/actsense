from rules.gitlab_ci.checks.secret_printed_to_log import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_echo_of_job_token():
    issues = _issues('build:\n  script:\n    - echo "$CI_JOB_TOKEN"\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "secret_printed_to_log"
    assert _field(issues[0], 'evidence.printed') == ['CI_JOB_TOKEN']


def test_flags_environment_dump():
    issues = _issues('build:\n  script:\n    - printenv\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "secret_printed_to_log"
    assert _field(issues[0], 'evidence.printed') == ['all environment variables']


def test_flags_kubeconfig_dump():
    issues = _issues('deploy:\n  script:\n    - cat $KUBECONFIG\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "secret_printed_to_log"
    assert _field(issues[0], 'evidence.printed') == ['KUBECONFIG']


def test_ignores_secrets_written_to_files_or_pipes():
    issues = _issues('build:\n  script:\n    - echo "$NPM_TOKEN" > .npmrc\n    - echo "$REGISTRY_PASSWORD" | docker login --password-stdin\n')
    assert len(issues) == 0
