from rules.gitlab_ci.checks.sensitive_files_in_artifacts import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_env_and_kubeconfig():
    issues = _issues('build:\n  script: [make]\n  artifacts:\n    paths: [.env, deploy/kubeconfig]\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "sensitive_files_in_artifacts"
    assert _field(issues[0], 'evidence.paths') == ['.env', 'deploy/kubeconfig']


def test_flags_terraform_state():
    issues = _issues('plan:\n  script: [terraform plan]\n  artifacts:\n    paths: [plan.tfplan]\n')
    assert len(issues) == 1


def test_ignores_build_outputs():
    issues = _issues('build:\n  script: [make]\n  artifacts:\n    paths: [dist/, coverage/]\n')
    assert len(issues) == 0
