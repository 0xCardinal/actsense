from rules.github_actions.helpers.gates import gates_for, strongest


def _wf(job_if=None, step_if=None, environment=None):
    job = {"runs-on": "ubuntu-latest", "steps": [{"name": "build", "run": "make"}]}
    if job_if:
        job["if"] = job_if
    if step_if:
        job["steps"][0]["if"] = step_if
    if environment:
        job["environment"] = environment
    return {"on": ["pull_request_target"], "jobs": {"j": job}}


def _types(gates):
    return [(g["type"], g["strength"]) for g in gates]


def test_same_repository_and_fork_checks_are_strong():
    for condition in ("github.event.pull_request.head.repo.full_name == github.repository",
                      "github.repository == github.event.pull_request.head.repo.full_name",
                      "github.event.pull_request.head.repo.fork == false",
                      "!github.event.pull_request.head.repo.fork"):
        assert _types(gates_for(_wf(condition), "j")) == [("same_repository", "strong")], condition


def test_negated_checks_are_not_gates():
    assert gates_for(_wf("github.event.pull_request.head.repo.full_name != github.repository"), "j") == []
    assert gates_for(_wf("github.event.pull_request.head.repo.fork == true"), "j") == []


def test_author_association_merged_and_workflow_run_event():
    assert _types(gates_for(_wf("contains(fromJSON('[\"OWNER\",\"MEMBER\"]'), github.event.comment.author_association)"), "j")) \
        == [("author_association", "strong")]
    assert _types(gates_for(_wf("github.event.pull_request.merged == true"), "j")) == [("merged_only", "strong")]
    assert _types(gates_for(_wf("github.event.workflow_run.event == 'push'"), "j")) == [("trusted_workflow_run", "strong")]


def test_labels_environments_and_or_are_weak_and_actor_is_none():
    assert _types(gates_for(_wf("contains(github.event.pull_request.labels.*.name, 'safe to test')"), "j")) == [("label", "weak")]
    assert _types(gates_for(_wf(environment={"name": "ci"}), "j")) == [("environment", "weak")]
    either = "github.event.pull_request.head.repo.fork == false || github.event_name == 'issue_comment'"
    assert _types(gates_for(_wf(either), "j")) == [("same_repository", "weak")]
    actor = gates_for(_wf("github.actor == 'dependabot[bot]'"), "j")
    assert _types(actor) == [("actor", "none")] and strongest(actor) == "none"


def test_step_conditions_count_only_for_named_steps():
    wf = _wf(step_if="github.event.pull_request.head.repo.fork == false")
    assert _types(gates_for(wf, "j", "build")) == [("same_repository", "strong")]
    assert gates_for(wf, "j") == [] and gates_for(wf, "j", "unnamed") == []
    assert gates_for(wf, "missing") == [] and gates_for({"jobs": None}, "j") == []


def test_negated_author_association_is_not_a_gate():
    assert gates_for(_wf("github.event.comment.author_association != 'OWNER'"), "j") == []
    assert gates_for(_wf("!contains(fromJSON('[\"OWNER\"]'), github.event.comment.author_association)"), "j") == []
