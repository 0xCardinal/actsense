from rules.github_actions.checks.unfiltered_network_traffic import check


def _wf(run):
    return {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest", "steps": [{"name": "fetch", "run": run}]}}}


def test_flags_curl_to_url():
    issues = check(_wf("curl -sS https://example.com/data"))
    assert len(issues) == 1
    assert issues[0]["type"] == "unfiltered_network_traffic"
    assert issues[0]["severity"] == "low"


def test_reports_once_per_step():
    assert len(check(_wf("curl https://a\nwget https://b"))) == 1


def test_rsync_is_not_netcat():
    assert check(_wf("rsync -a src/ dst 2")) == []
