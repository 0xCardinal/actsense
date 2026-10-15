from rules.github_actions.checks.step_summary_injection import check


def test_flags_untrusted_text_in_summary():
    wf = {"on": ["pull_request"], "jobs": {"j": {"steps": [
        {"run": 'echo "### ${{ github.event.pull_request.title }}" >> $GITHUB_STEP_SUMMARY'},
        {"env": {"BODY": "${{ github.event.pull_request.body }}"}, "run": 'echo "$BODY" >> "$GITHUB_STEP_SUMMARY"'},
    ]}}}
    issues = check(wf)
    assert [(i["type"], i["severity"]) for i in issues] == [("step_summary_injection", "low")] * 2


def test_ignores_trusted_summary_text():
    wf = {"on": ["push"], "jobs": {"j": {"steps": [{"run": 'echo "Built ${{ github.sha }}" >> $GITHUB_STEP_SUMMARY'}]}}}
    assert check(wf) == []
