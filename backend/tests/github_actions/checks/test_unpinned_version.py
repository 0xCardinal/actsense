import pytest

from rules.github_actions.checks.unpinned_version import check


@pytest.mark.parametrize("ref, reference_type", [
    ("actions/checkout", "missing"),
    ("actions/checkout@main", "branch"),
    ("actions/checkout@release-1", "unrecognized"),
    ("docker://alpine:3.20", "docker_tag"),
])
def test_flags_unpinned_references(ref, reference_type):
    issues = check(ref)
    assert len(issues) == 1
    assert issues[0]["type"] == "unpinned_version" and issues[0]["severity"] == "high"
    assert issues[0]["evidence"]["reference_type"] == reference_type


@pytest.mark.parametrize("ref", [
    "actions/checkout@v4",
    "actions/checkout@10.20.30",
    "actions/checkout@" + "a" * 40,
    "actions/checkout@deadbee",
    "docker://alpine@sha256:" + "a" * 64,
])
def test_accepts_pinned_references(ref):
    assert check(ref) == []


def test_flags_fixture_actions(workflow_with_unpinned_actions):
    refs = [s["uses"] for s in workflow_with_unpinned_actions["jobs"]["test"]["steps"] if "uses" in s]
    assert any(check(ref) for ref in refs)
