from rules.gitlab_ci.checks.obfuscated_execution import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_base64_pipe_shell():
    issues = _issues('build:\n  script:\n    - echo aGVsbG8= | base64 -d | sh\n')
    assert len(issues) == 1


def test_flags_eval_of_decoded():
    issues = _issues('build:\n  script:\n    - eval "$(echo $PAYLOAD | base64 --decode)"\n')
    assert len(issues) == 1


def test_ignores_decoding_to_files():
    issues = _issues('build:\n  script:\n    - echo "$CERT" | base64 -d > cert.pem\n')
    assert len(issues) == 0
