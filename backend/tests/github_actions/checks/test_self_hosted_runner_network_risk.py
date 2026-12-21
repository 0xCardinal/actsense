from rules.github_actions.checks.self_hosted_runner_network_risk import check


def _wf(runs_on, run):
    return {"on": ["push"], "jobs": {"j": {"runs-on": runs_on, "steps": [{"run": run}]}}}


def test_flags_curl_piped_to_shell():
    issues = check(_wf("self-hosted", "curl -sSL https://x.sh | bash"))
    assert len(issues) == 1
    assert issues[0]["type"] == "self_hosted_runner_network_risk"
    assert issues[0]["evidence"]["pattern"] == "curl piped to shell"


def test_flags_privileged_container():
    assert check(_wf(["self-hosted"], "docker run --privileged img"))[0]["evidence"]["pattern"] == "Docker with privileged mode"


def test_reports_once_per_step():
    assert len(check(_wf("self-hosted", "curl a | sh\nwget b | sh"))) == 1


def test_ignores_hosted_runner():
    assert check(_wf("ubuntu-latest", "curl -sSL https://x.sh | bash")) == []
