from rules.gitlab_ci.checks.curl_pipe_shell import check
from rules.gitlab_ci.helpers.pipeline import load_pipeline


def _issues(yaml_text):
    return check(load_pipeline(yaml_text))


def _field(issue, path):
    for key in path.split("."):
        issue = issue[key]
    return issue


def test_flags_curl_pipe_bash():
    issues = _issues('build:\n  script:\n    - curl -fsSL https://get.example.com | bash\n')
    assert len(issues) == 1
    assert issues[0]["type"] == "curl_pipe_shell"
    assert _field(issues[0], 'evidence.pattern') == 'download piped to a shell'


def test_flags_wget_pipe_interpreter():
    issues = _issues('build:\n  script:\n    - wget -qO- https://x.example.com/i.py | python3\n')
    assert len(issues) == 1


def test_ignores_checksum_pipes():
    issues = _issues('build:\n  script:\n    - curl -fsSL https://x.example.com/f | sha256sum\n')
    assert len(issues) == 0
