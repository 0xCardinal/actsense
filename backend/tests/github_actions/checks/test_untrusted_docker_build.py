import pytest

from rules.github_actions.checks.untrusted_docker_build import check

HEAD = {"uses": "actions/checkout@v4", "with": {"ref": "${{ github.event.pull_request.head.sha }}"}}


def _wf(on, steps):
    return {"on": on, "jobs": {"image": {"runs-on": "ubuntu-latest", "steps": steps}}}


@pytest.mark.parametrize("run", [
    "docker build -t app .", "docker buildx build --push .", "buildah bud -f Dockerfile .",
    "podman build .", "nerdctl build .", "/kaniko/executor --context .", "docker compose build",
])
def test_flags_build_commands_after_pr_checkout(run):
    issues = check(_wf(["pull_request_target"], [HEAD, {"run": run}]))
    assert [(i["type"], i["severity"]) for i in issues] == [("untrusted_docker_build", "critical")]


def test_flags_build_actions():
    issues = check(_wf(["pull_request_target"], [HEAD, {"uses": "docker/build-push-action@v6", "with": {"context": "."}}]))
    assert issues[0]["builder"] == "docker/build-push-action"


def test_ignores_builds_of_trusted_code():
    assert check(_wf(["pull_request_target"], [{"uses": "actions/checkout@v4"}, {"run": "docker build ."}])) == []
    assert check(_wf(["pull_request"], [HEAD, {"run": "docker build ."}])) == []
    assert check(_wf(["pull_request_target"], [{"run": "docker build ."}, HEAD])) == []
