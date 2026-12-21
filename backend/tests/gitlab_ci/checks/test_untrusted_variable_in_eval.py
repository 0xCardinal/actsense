from rules.gitlab_ci.checks.untrusted_variable_in_eval import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_commit_message_in_eval():
    issues = _issues('build:\n  script:\n    - eval "$CI_COMMIT_MESSAGE"\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "untrusted_variable_in_eval"
    assert _field(issues[0], 'evidence.variables') == ['CI_COMMIT_MESSAGE']


def test_flags_branch_name_in_sh_c():
    issues = _issues('build:\n  script:\n    - sh -c "deploy ${CI_COMMIT_REF_NAME}"\n')
    assert len(issues) == 1


def test_ignores_quoted_use_as_data():
    issues = _issues('build:\n  script:\n    - echo "$CI_COMMIT_MESSAGE"\n')
    assert len(issues) == 0
