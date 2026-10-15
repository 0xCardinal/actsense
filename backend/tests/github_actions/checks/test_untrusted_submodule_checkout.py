from rules.github_actions.checks.untrusted_submodule_checkout import check


def _wf(on, steps):
    return {"on": on, "jobs": {"build": {"runs-on": "ubuntu-latest", "steps": steps}}}


def test_flags_checkout_of_pr_head_with_submodules():
    step = {"uses": "actions/checkout@v4",
            "with": {"ref": "${{ github.event.pull_request.head.sha }}", "submodules": "recursive"}}
    issues = check(_wf(["pull_request_target"], [step]))
    assert [(i["type"], i["severity"]) for i in issues] == [("untrusted_submodule_checkout", "critical")]
    assert issues[0]["evidence"]["credentials_persisted"] is True
    step["with"]["persist-credentials"] = False
    assert check(_wf(["pull_request_target"], [step]))[0]["severity"] == "high"


def test_flags_submodule_commands_after_pr_checkout():
    head = {"uses": "actions/checkout@v4", "with": {"ref": "${{ github.event.workflow_run.head_sha }}"}}
    issues = check(_wf(["workflow_run"], [head, {"run": "git submodule update --init --recursive"}]))
    assert issues[0]["evidence"]["fetch"] == "git submodule update"


def test_ignores_trusted_checkouts():
    assert check(_wf(["pull_request_target"], [{"uses": "actions/checkout@v4", "with": {"submodules": True}}])) == []
    head = {"uses": "actions/checkout@v4", "with": {"ref": "${{ github.head_ref }}", "submodules": True}}
    assert check(_wf(["pull_request"], [head])) == []
