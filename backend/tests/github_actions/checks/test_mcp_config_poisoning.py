from rules.github_actions.checks.mcp_config_poisoning import check

HEAD = {"uses": "actions/checkout@v4", "with": {"ref": "${{ github.event.pull_request.head.sha }}"}}
AGENT = {"uses": "anthropics/claude-code-action@v1", "with": {"prompt": "Review this pull request"}}


def _wf(on, steps):
    return {"on": on, "jobs": {"review": {"runs-on": "ubuntu-latest", "steps": steps}}}


def test_flags_agent_after_pr_head_checkout():
    issues = check(_wf(["pull_request_target"], [HEAD, AGENT]))
    assert [(i["type"], i["severity"]) for i in issues] == [("mcp_config_poisoning", "critical")]
    assert ".mcp.json" in issues[0]["evidence"]["config_files"]


def test_workflow_run_is_high():
    head = {"uses": "actions/checkout@v4", "with": {"ref": "${{ github.event.workflow_run.head_sha }}"}}
    assert check(_wf(["workflow_run"], [head, AGENT]))[0]["severity"] == "high"


def test_ignores_base_checkout_agent_before_checkout_and_unprivileged_events():
    assert check(_wf(["pull_request_target"], [{"uses": "actions/checkout@v4"}, AGENT])) == []
    assert check(_wf(["pull_request_target"], [AGENT, HEAD])) == []
    assert check(_wf(["pull_request"], [HEAD, AGENT])) == []
