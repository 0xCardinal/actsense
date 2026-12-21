from rules.github_actions.checks.branch_protection_bypass import check


def _wf(on, step):
    return {"on": on, "jobs": {"j": {"runs-on": "ubuntu-latest", "steps": [step]}}}


def test_flags_gh_pr_merge():
    issues = check(_wf(["pull_request"], {"run": "gh pr merge 1 --auto"}))
    assert len(issues) == 1
    assert issues[0]["type"] == "branch_protection_bypass"


def test_flags_reviews_api_call():
    assert len(check(_wf(["pull_request"], {"run": "curl -X POST $API/pulls/1/reviews"}))) == 1


def test_flags_auto_approve_action():
    issues = check(_wf({"pull_request_target": {}}, {"uses": "hmarr/auto-approve-action@v3"}))
    assert issues[0]["action"] == "hmarr/auto-approve-action@v3"


def test_ignores_git_merge():
    assert check(_wf(["pull_request"], {"run": "git merge main"})) == []


def test_ignores_push_trigger():
    assert check(_wf(["push"], {"run": "gh pr merge 1"})) == []
