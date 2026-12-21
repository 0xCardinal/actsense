import pytest

from rules.github_actions.checks.ref_version_mismatch import check


@pytest.mark.asyncio
async def test_ref_version_mismatch():
    class FakeClient:
        async def resolve_tag_to_sha(self, owner, repo, tag):
            return {"v1": "a" * 40, "v2": "b" * 40}.get(tag)
    content = "jobs:\n  j:\n    steps:\n      - uses: actions/checkout@" + "b" * 40 + "  # v1"
    issues = await check(content, FakeClient())
    assert len(issues) == 1 and issues[0]["type"] == "ref_version_mismatch"


@pytest.mark.asyncio
async def test_ref_version_mismatch_match_ok():
    class FakeClient:
        async def resolve_tag_to_sha(self, owner, repo, tag):
            return "a" * 40
    content = "jobs:\n  j:\n    steps:\n      - uses: actions/checkout@" + "a" * 40 + "  # v1"
    assert await check(content, FakeClient()) == []


@pytest.mark.asyncio
async def test_ref_version_mismatch_no_client():
    content = "uses: actions/checkout@" + "b" * 40 + "  # v1"
    assert await check(content, None) == []
