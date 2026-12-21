"""Tests for auditing a repository from files the browser read from disk."""
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import main
import reports
from analysis_storage import AnalysisStorage
from dismissals import DismissalStore
from findings import iter_findings
from github_client import GitHubClient
from local_repository import LocalRepository, LocalRepositoryClient
from verdicts import VerdictStore

INJECTION = """on: issues
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.issue.title }}"
"""
CLEAN = INJECTION.replace("${{ github.event.issue.title }}", "hello")
USES_LOCAL = """on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/setup
"""
DOCKER_ACTION = "name: setup\nruns:\n  using: docker\n  image: ../../../Dockerfile\n"


def _local(files=None, **extra):
    return {"name": "my repo", "files": files or {".github/workflows/ci.yml": INJECTION}, **extra}


@pytest.fixture
def api(tmp_path):
    with patch.object(main, "storage", AnalysisStorage(str(tmp_path / "analyses"))), \
            patch.object(main, "dismissals", DismissalStore(str(tmp_path / "dismissals.json"))), \
            patch.object(main, "verdicts", VerdictStore(str(tmp_path / "verdicts.json"))), \
            patch.object(GitHubClient, "get_repository_info", AsyncMock(return_value=None)) as info, \
            patch.object(GitHubClient, "_get", AsyncMock(side_effect=AssertionError("network"))):
        client = TestClient(main.app)
        client.repository_info = info
        yield client


def _types(analysis):
    return {i["type"] for n in analysis["graph"]["nodes"] for i in n["issues"]}


class TestClientBehaviour:
    @pytest.mark.asyncio
    async def test_other_refs_of_the_same_repository_come_from_github(self):
        client = LocalRepositoryClient(LocalRepository(**_local(repository="acme/api")))
        with patch.object(GitHubClient, "get_file_content", AsyncMock(return_value="remote")) as remote:
            path = ".github/workflows/ci.yml"
            assert await client.get_file_content("acme", "api", path, ref="main") == INJECTION
            assert await client.get_file_content("acme", "api", path, ref="v1") == "remote"
            assert await client.get_file_content("other", "api", path) == "remote"
            assert remote.await_count == 2

    @pytest.mark.asyncio
    async def test_missing_file_is_404_without_asking_github(self):
        client = LocalRepositoryClient(LocalRepository(**_local(repository="acme/api")))
        with pytest.raises(HTTPException) as exc:
            await client.get_file_content("acme", "api", "action.yml")
        assert exc.value.status_code == 404

    @pytest.mark.asyncio
    async def test_github_metadata_wins_and_failure_is_tolerated(self):
        client = LocalRepositoryClient(LocalRepository(**_local(repository="acme/api", default_branch="dev")))
        with patch.object(GitHubClient, "get_repository_info", AsyncMock(side_effect=HTTPException(403))):
            assert (await client.get_repository_info("acme", "api"))["default_branch"] == "dev"
        published = {"private": False, "default_branch": "trunk"}
        with patch.object(GitHubClient, "get_repository_info", AsyncMock(return_value=published)):
            assert await client.get_repository_info("acme", "api") == published
        assert client.ref == "trunk"

    @pytest.mark.parametrize("payload,status", [
        (_local({"README.md": "hi"}), 400),
        (_local({".github/workflows/nested/ci.yml": CLEAN}), 400),
        (_local(repository="not-a-slug"), 400),
    ])
    def test_rejects_bad_input(self, payload, status):
        with pytest.raises(HTTPException) as exc:
            LocalRepositoryClient(LocalRepository(**payload))
        assert exc.value.status_code == status


class TestAudit:
    def test_audits_folder_without_remote(self, api):
        response = api.post("/api/audit", json={"local": _local()})
        assert response.status_code == 200
        body = response.json()
        assert body["repository"] == "local/my-repo"
        assert body["method"] == "local"
        assert "risky_context_usage" in _types(body)
        api.repository_info.assert_not_awaited()

    def test_follows_local_actions_and_dockerfiles(self, api):
        body = api.post("/api/audit", json={"local": _local({
            ".github/workflows/ci.yml": USES_LOCAL,
            ".github/actions/setup/action.yml": DOCKER_ACTION,
            "Dockerfile": "FROM alpine:3.20\n",
        })}).json()
        ids = {n["id"] for n in body["graph"]["nodes"]}
        assert "local/my-repo/.github/actions/setup@main" in ids
        assert "image://alpine:3.20" in ids

    def test_reports_do_not_link_to_github(self, api):
        body = api.post("/api/audit", json={"local": _local(repository="acme/api")}).json()
        assert body["repository"] == "acme/api"
        findings = list(iter_findings(body))
        assert findings
        assert all(reports._github_url(f, body) is None for f in findings)

    def test_drift_ignores_github_scans_of_the_repository(self, api):
        main.storage.save_analysis("acme/api", None, {"nodes": [], "edges": []}, {}, method="api")
        first = api.post("/api/audit", json={"local": _local(repository="acme/api")}).json()
        assert not first["drift"].get("against")
        second = api.post("/api/audit", json={"local": _local(repository="acme/api")}).json()
        assert second["drift"]["against"] == first["id"]
        assert main.storage.latest_for("acme/api")["method"] == "api"


class TestRecheck:
    def test_recheck_archives_what_was_fixed(self, api):
        first = api.post("/api/audit", json={"local": _local()}).json()
        fixed = _local({".github/workflows/ci.yml": CLEAN})
        body = api.post(f"/api/analyses/{first['id']}/recheck", json={"local": fixed}).json()
        assert body["drift"]["against"] == first["id"]
        assert body["drift"]["counts"]["fixed"] > 0
        assert body["archived"]

    def test_recheck_needs_the_same_folder(self, api):
        first = api.post("/api/audit", json={"local": _local()}).json()
        url = f"/api/analyses/{first['id']}/recheck"
        assert api.post(url, json={}).status_code == 400
        other = api.post(url, json={"local": {**_local(), "name": "other"}})
        assert other.status_code == 400
        assert "local/other" in other.json()["detail"]
