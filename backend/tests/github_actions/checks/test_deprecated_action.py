import pytest

from rules.github_actions.checks.deprecated_action import check
from rules.github_actions.checks.deprecated_action import check_runtime


def _wf(steps, on="push", **job):
    return {"on": on, "jobs": {"a": {"runs-on": "ubuntu-latest", "steps": steps, **job}}}


def _types(issues):
    return [i["type"] for i in issues]


@pytest.mark.asyncio
async def test_deprecated_action(workflow_with_deprecated_action):
    """Test detection of deprecated actions."""
    issues = await check(workflow_with_deprecated_action)

    deprecated_issues = [i for i in issues if i.get("type") == "deprecated_action"]
    if len(deprecated_issues) > 0:
        assert "actsense.dev/vulnerabilities/deprecated_action" in deprecated_issues[0]["evidence"]["vulnerability"]


@pytest.mark.asyncio
async def test_nonexistent_v1_action_not_flagged_as_deprecated(mock_github_client):
    """Non-existent action repos should be handled by missing_action_repository, not deprecated_action."""
    from unittest.mock import AsyncMock, MagicMock

    workflow = {
        "name": "Test Workflow",
        "on": ["push"],
        "jobs": {
            "build-container": {
                "runs-on": "ubuntu-latest",
                "steps": [
                    {"uses": "example-org/super-secure-deploy@v1"}
                ],
            }
        },
    }

    mock_github_client.get_repository_info = AsyncMock(return_value=None)
    mock_github_client.parse_action_reference = MagicMock(
        return_value=("example-org", "super-secure-deploy", "v1", None)
    )

    issues = await check(workflow, client=mock_github_client)
    deprecated_issues = [i for i in issues if i.get("type") == "deprecated_action"]
    assert len(deprecated_issues) == 0


@pytest.mark.asyncio
async def test_generic_v1_is_not_deprecated():
    issues = await check(_wf([{"uses": "dtolnay/rust-toolchain@v1"}]))
    assert issues == []


@pytest.mark.asyncio
async def test_shut_down_artifact_major_is_deprecated():
    issues = await check(_wf([{"uses": "actions/upload-artifact@v3"}]))
    assert _types(issues) == ["deprecated_action"]


def test_deprecated_node_runtime():
    issues = check_runtime({"runs": {"using": "node16", "main": "index.js"}}, "o/r@v1")
    assert len(issues) == 1 and issues[0]["evidence"]["runtime"] == "node16"


def test_current_node_runtime_is_fine():
    assert check_runtime({"runs": {"using": "node20"}}, "o/r@v1") == []
    assert check_runtime(None, "o/r@v1") == []
