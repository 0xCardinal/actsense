import pytest

from rules.github_actions.checks.malicious_curl_pipe_bash import check


def _wf(steps, on="push", **job):
    return {"on": on, "jobs": {"a": {"runs-on": "ubuntu-latest", "steps": steps, **job}}}


def _types(issues):
    return [i["type"] for i in issues]


def test_malicious_curl_pipe_bash(workflow_with_curl_pipe_bash):
    """Test detection of curl piped to bash."""
    issues = check(workflow_with_curl_pipe_bash)

    curl_issues = [i for i in issues if i.get("type") == "malicious_curl_pipe_bash"]
    assert len(curl_issues) > 0
    assert "actsense.dev/vulnerabilities/malicious_curl_pipe_bash" in curl_issues[0]["evidence"]["vulnerability"]


def test_pipe_to_checksum_is_not_pipe_to_shell():
    wf = _wf([{"run": "curl -sL https://x/y.tgz | sha256sum -c sums"}])
    assert check(wf) == []


@pytest.mark.parametrize("cmd", [
    "curl -fsSL https://x/install.sh | bash",
    "curl -fsSL https://x/install.sh | sudo -E bash -",
    "wget -qO- https://x | sh",
])
def test_real_pipe_to_shell(cmd):
    assert _types(check(_wf([{"run": cmd}]))) == ["malicious_curl_pipe_bash"]


def test_flags_workflow_with_curl_pipe_bash(workflow_with_curl_pipe_bash):
    issues = check(workflow_with_curl_pipe_bash)
    curl_issues = [i for i in issues if i.get("type") == "malicious_curl_pipe_bash"]
    assert len(curl_issues) > 0
