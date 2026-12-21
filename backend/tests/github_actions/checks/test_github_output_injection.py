from rules.github_actions.checks.github_output_injection import check


def test_github_output_injection_high():
    wf = {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest", "steps": [
        {"run": 'echo "name=${{ github.event.pull_request.title }}" >> $GITHUB_OUTPUT'}
    ]}}}
    issues = check(wf)
    out_issues = [i for i in issues if i["type"] == "github_output_injection"]
    assert len(out_issues) == 1
    assert out_issues[0]["severity"] == "high"
