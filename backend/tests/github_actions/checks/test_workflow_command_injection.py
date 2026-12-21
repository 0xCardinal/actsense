from rules.github_actions.checks.workflow_command_injection import check

ENV = {"TITLE": "${{ github.event.pull_request.title }}"}


def _wf(steps):
    return {"on": ["pull_request_target"], "jobs": {"j": {"runs-on": "ubuntu-latest", "steps": steps}}}


def test_flags_printing_untrusted_env_var():
    issues = check(_wf([{"env": ENV, "run": 'echo "PR: $TITLE"'}]))
    assert [(i["type"], i["severity"]) for i in issues] == [("workflow_command_injection", "medium")]


def test_high_when_the_steps_outputs_are_used():
    steps = [{"id": "meta", "env": ENV, "run": 'echo "$TITLE"'},
             {"run": "deploy ${{ steps.meta.outputs.target }}"}]
    issues = check(_wf(steps))
    assert issues[0]["severity"] == "high" and issues[0]["evidence"]["outputs_consumed"] is True


def test_ignores_redirected_piped_or_single_quoted_output():
    assert check(_wf([{"env": ENV, "run": 'echo "$TITLE" > title.txt'}])) == []
    assert check(_wf([{"env": ENV, "run": 'echo "$TITLE" | jq -R .'}])) == []
    assert check(_wf([{"env": ENV, "run": "echo '$TITLE'"}])) == []
    assert check(_wf([{"env": {"SHA": "${{ github.sha }}"}, "run": 'echo "$SHA"'}])) == []
