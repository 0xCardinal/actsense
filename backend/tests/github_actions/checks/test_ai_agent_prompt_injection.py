from rules.github_actions.checks.ai_agent_prompt_injection import check


def _wf(on, step):
    return {"on": on, "jobs": {"triage": {"runs-on": "ubuntu-latest", "steps": [step]}}}


def test_flags_event_text_in_prompt_as_critical():
    step = {"uses": "anthropics/claude-code-action@v1",
            "with": {"prompt": "Triage this issue: ${{ github.event.issue.body }}"}}
    issues = check(_wf({"issues": {"types": ["opened"]}}, step))
    assert [(i["type"], i["severity"]) for i in issues] == [("ai_agent_prompt_injection", "critical")]
    assert issues[0]["evidence"]["untrusted_contexts"] == ["github.event.issue.body"]


def test_flags_agent_cli_with_interpolated_prompt():
    step = {"run": 'claude -p "Review ${{ github.event.pull_request.title }}" --allowedTools Read'}
    issues = check(_wf(["pull_request_target"], step))
    assert issues and issues[0]["severity"] == "critical"
    assert issues[0]["evidence"]["agent"] == "agent CLI"


def test_agent_on_untrusted_event_is_medium_unless_open_to_all():
    step = {"uses": "anthropics/claude-code-action@v1", "with": {"anthropic_api_key": "${{ secrets.KEY }}"}}
    assert check(_wf(["issue_comment"], step))[0]["severity"] == "medium"
    step["with"]["allowed_non_write_users"] = "*"
    assert check(_wf(["issue_comment"], step))[0]["severity"] == "high"


def test_ignores_agent_on_trusted_events_and_non_agents():
    step = {"uses": "anthropics/claude-code-action@v1", "with": {"prompt": "Summarise the release"}}
    assert check(_wf(["push", "workflow_dispatch"], step)) == []
    assert check(_wf(["issues"], {"uses": "actions/checkout@v4"})) == []
    assert check(_wf(["issues"], {"run": "echo claude is great"})) == []
