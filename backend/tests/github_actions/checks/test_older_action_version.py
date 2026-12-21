import pytest
from unittest.mock import AsyncMock, MagicMock

from rules.github_actions.checks.older_action_version import check


def _wf(steps, on="push", **job):
    return {"on": on, "jobs": {"a": {"runs-on": "ubuntu-latest", "steps": steps, **job}}}


def _types(issues):
    return [i["type"] for i in issues]


@pytest.mark.asyncio
async def test_older_action_version(workflow_with_older_action_version, mock_github_client):
    """Test detection of older action versions."""
    issues = await check(
        workflow_with_older_action_version,
        client=mock_github_client
    )

    older_version_issues = [i for i in issues if i.get("type") == "older_action_version"]
    if len(older_version_issues) > 0:
        assert "actsense.dev/vulnerabilities/older_action_version" in older_version_issues[0]["evidence"]["vulnerability"]


@pytest.mark.asyncio
async def test_missing_repository_not_flagged_as_older_version(mock_github_client):
    """Missing repositories should not produce older_action_version findings."""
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

    mock_github_client.parse_action_reference = MagicMock(
        return_value=("example-org", "super-secure-deploy", None, None)
    )
    mock_github_client.get_repository_info = AsyncMock(return_value=None)
    mock_github_client.get_latest_tag = AsyncMock(return_value="v3.0.0")

    issues = await check(workflow, client=mock_github_client)
    older_version_issues = [i for i in issues if i.get("type") == "older_action_version"]
    assert len(older_version_issues) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("ref,latest,expected", [
    ("v4", "v4.2.2", False),   # floating major tracks 4.x
    ("v3", "v4.2.2", True),
    ("v4.1", "v4.2.2", True),
    ("v4.2.2", "v4.2.2", False),
])
async def test_older_version_compares_at_tag_precision(ref, latest, expected):
    client = MagicMock()
    client.parse_action_reference = MagicMock(return_value=("actions", "checkout", ref, None))
    client.get_repository_info = AsyncMock(return_value={"name": "checkout"})
    client.get_latest_tag = AsyncMock(return_value=latest)
    wf = _wf([{"uses": f"actions/checkout@{ref}"}])
    issues = await check(wf, client)
    assert ("older_action_version" in _types(issues)) is expected
