from rules.github_actions.checks.spoofable_actor_condition import check


def test_flags_job_condition():
    wf = {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest",
          "if": "github.actor == 'dependabot[bot]'", "steps": []}}}
    issues = check(wf)
    assert len(issues) == 1 and issues[0]["type"] == "spoofable_actor_condition"


def test_flags_step_condition():
    wf = {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest",
          "steps": [{"if": "github.triggering_actor != 'evil'", "run": "x"}]}}}
    assert len(check(wf)) == 1


def test_flags_actor_inside_contains():
    wf = {"jobs": {"j": {"if": "contains(fromJson('[\"a\"]'), github.actor)", "steps": []}}}
    assert len(check(wf)) == 1


def test_ignores_other_conditions():
    wf = {"on": ["push"], "jobs": {"j": {"runs-on": "ubuntu-latest",
          "if": "github.event_name == 'push'", "steps": []}}}
    assert check(wf) == []
