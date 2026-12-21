import pytest

from rules.github_actions.checks.env_indirection_injection import check


def _wf(on, step, job_env=None):
    job = {"runs-on": "ubuntu-latest", "steps": [step]}
    if job_env:
        job["env"] = job_env
    return {"on": on, "jobs": {"j": job}}


@pytest.mark.parametrize("run,sink", [
    ('eval "$TITLE"', "eval"),
    ('bash -c "echo $TITLE"', "bash -c"),
    ('sh -c "$TITLE"', "sh -c"),
    ("Invoke-Expression $env:TITLE", "Invoke-Expression"),
    ('python3 -c "print(\'$TITLE\')"', "python3 -c"),
])
def test_flags_tainted_env_var_executed(run, sink):
    step = {"env": {"TITLE": "${{ github.event.issue.title }}"}, "run": run}
    issues = check(_wf(["issues"], step))
    assert [(i["type"], i["severity"], i["sink"]) for i in issues] == [("env_indirection_injection", "critical", sink)]


def test_job_env_and_unprivileged_trigger():
    step = {"run": 'eval "$BRANCH"'}
    issues = check(_wf(["pull_request"], step, {"BRANCH": "${{ github.head_ref }}"}))
    assert issues[0]["severity"] == "high"
    assert issues[0]["evidence"]["untrusted_contexts"] == ["github.head_ref"]


def test_ignores_quoted_data_use_and_single_quoted_inner_script():
    env = {"TITLE": "${{ github.event.issue.title }}"}
    assert check(_wf(["issues"], {"env": env, "run": 'echo "$TITLE"'})) == []
    assert check(_wf(["issues"], {"env": env, "run": "bash -c 'echo \"$TITLE\"'"})) == []
    assert check(_wf(["issues"], {"env": {"SHA": "${{ github.sha }}"}, "run": 'eval "$SHA"'})) == []
