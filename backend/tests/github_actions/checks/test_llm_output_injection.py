from rules.github_actions.checks.llm_output_injection import check


def _wf(on, steps):
    return {"on": on, "jobs": {"label": {"runs-on": "ubuntu-latest", "steps": steps}}}


def test_flags_model_output_in_run_script():
    steps = [
        {"id": "ai", "uses": "actions/ai-inference@v1", "with": {"prompt": "Pick a label"}},
        {"run": "gh issue edit 1 --add-label ${{ steps.ai.outputs.response }}"},
    ]
    issues = check(_wf(["issues"], steps))
    assert [(i["type"], i["severity"]) for i in issues] == [("llm_output_injection", "critical")]
    assert issues[0]["evidence"]["llm_steps"] == ["ai"]
    assert check(_wf(["workflow_dispatch"], steps))[0]["severity"] == "high"


def test_ignores_output_passed_through_env_and_non_llm_steps():
    steps = [
        {"id": "ai", "uses": "actions/ai-inference@v1"},
        {"env": {"LABEL": "${{ steps.ai.outputs.response }}"}, "run": 'echo "$LABEL"'},
        {"id": "meta", "uses": "docker/metadata-action@v5"},
        {"run": "echo ${{ steps.meta.outputs.tags }}"},
    ]
    assert check(_wf(["issues"], steps)) == []


def test_output_used_before_the_llm_step_is_not_flagged():
    steps = [{"run": "echo ${{ steps.ai.outputs.response }}"}, {"id": "ai", "uses": "actions/ai-inference@v1"}]
    assert check(_wf(["issues"], steps)) == []
