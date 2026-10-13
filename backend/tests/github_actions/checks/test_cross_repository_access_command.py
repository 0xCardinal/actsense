from rules.github_actions.checks.cross_repository_access_command import check


def _wf(run):
    return {"jobs": {"j": {"steps": [{"name": "fetch", "run": run}]}}}


def test_flags_git_clone_of_github_repo():
    issues = check(_wf("git clone https://github.com/other/repo"))
    assert len(issues) == 1
    assert issues[0]["evidence"]["pattern"] == "Git clone from GitHub"


def test_flags_gh_repo_clone_and_api_access():
    assert len(check(_wf("gh repo clone other/repo"))) == 1
    assert len(check(_wf("curl https://api.github.com/repos/other/repo/contents"))) == 1


def test_reports_once_per_step():
    assert len(check(_wf("gh repo clone a/b\ngit clone https://github.com/c/d"))) == 1


def test_ignores_other_commands():
    assert check(_wf("git fetch origin")) == []
