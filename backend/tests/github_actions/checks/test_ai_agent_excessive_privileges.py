from rules.github_actions.checks.ai_agent_excessive_privileges import check


def _wf(on, step, permissions=None):
    job = {"runs-on": "ubuntu-latest", "steps": [step]}
    if permissions is not None:
        job["permissions"] = permissions
    return {"on": on, "jobs": {"agent": job}}


def test_flags_unrestricted_bash_on_untrusted_event_as_high():
    step = {"uses": "anthropics/claude-code-action@v1", "with": {"allowed_tools": "Bash,Read"}}
    issues = check(_wf(["issue_comment"], step, {"contents": "read"}))
    assert [(i["type"], i["severity"]) for i in issues] == [("ai_agent_excessive_privileges", "high")]
    assert "allowed_tools: unrestricted Bash" in issues[0]["evidence"]["capabilities"]


def test_flags_permission_bypass_flags_and_write_token():
    step = {"run": "claude -p 'fix lint' --dangerously-skip-permissions"}
    issues = check(_wf(["push"], step, {"contents": "write"}))
    assert issues[0]["severity"] == "medium"
    assert set(issues[0]["evidence"]["capabilities"]) == {"--dangerously-skip-permissions", "token: contents"}
    codex = {"uses": "openai/codex-action@v1", "with": {"sandbox": "danger-full-access"}}
    assert check(_wf(["push"], codex, {"contents": "read"}))


def test_ignores_restricted_agent_with_read_token():
    step = {"uses": "anthropics/claude-code-action@v1", "with": {"allowed_tools": "Bash(npm test),Read"}}
    assert check(_wf(["issue_comment"], step, {"contents": "read", "issues": "write"})) == []
