import copy
import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

import main
import validation
from graph_builder import GraphBuilder

VERDICT = {"verdict": "false_positive", "severity": "low", "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:L/I:N/A:N",
           "reasoning": "The job only runs for branches of this repository.", "gates_checked": ["head.repo.full_name"],
           "exploit_steps": []}


class FakeMessages:
    def __init__(self, text=json.dumps(VERDICT), stop_reason="end_turn"):
        self.text, self.stop_reason, self.calls = text, stop_reason, []

    async def create(self, **kwargs):
        self.calls.append(kwargs)
        return SimpleNamespace(stop_reason=self.stop_reason, stop_details=None, model="claude-opus-5-5",
                               content=[SimpleNamespace(type="text", text=self.text)])


class FakeClient:
    def __init__(self, messages):
        self.beta = SimpleNamespace(messages=messages)

    async def close(self):
        pass


def _issue():
    return {"type": "insecure_pull_request_target", "severity": "critical", "message": "m", "job": "build",
            "fingerprint": "fp1", "exploit_path": {"source": "s", "sink": "k", "outcomes": []}}


async def test_validate_finding_sends_file_and_schema_and_scores_vector():
    messages = FakeMessages()
    verdict = await validation.validate_finding(_issue(), ".github/workflows/pr.yml", "on: push\n", FakeClient(messages))
    assert verdict["verdict"] == "false_positive" and verdict["cvss"]["score"] == 2.2
    call = messages.calls[0]
    assert call["model"] == "claude-opus-5-5"
    assert call["output_config"]["format"]["schema"] == validation.VERDICT_SCHEMA
    assert call["fallbacks"] == "default"
    assert "<workflow_file path=\".github/workflows/pr.yml\">\non: push" in call["messages"][0]["content"]


async def test_validate_finding_reports_refusals_truncation_and_bad_json():
    for messages in (FakeMessages(stop_reason="refusal"), FakeMessages(stop_reason="max_tokens"), FakeMessages(text="nope")):
        with pytest.raises(validation.ValidationError):
            await validation.validate_finding(_issue(), "x", None, FakeClient(messages))


def test_unusable_vector_keeps_the_verdict():
    assert validation.parse_verdict(json.dumps({**VERDICT, "cvss_vector": "high"}))["cvss"] is None
    assert "unavailable" in validation.build_user_message(_issue(), "x", None)


def _store(repository="o/r"):
    graph = GraphBuilder()
    graph.add_node("o/r:pr.yml", "pr.yml", "workflow", {"path": ".github/workflows/pr.yml"})
    graph.add_issues_to_node("o/r:pr.yml", [{k: v for k, v in _issue().items() if k != "fingerprint"}])
    return main.storage.save_analysis(repository=repository, action=None, graph_data=copy.deepcopy(graph.get_graph_data()),
                                      statistics=graph.get_statistics())


def test_validate_endpoint_stores_ai_validation_beside_verdicts():
    api = TestClient(main.app)
    analysis_id = _store()
    fp = api.get(f"/api/analyses/{analysis_id}").json()["graph"]["nodes"][0]["issues"][0]["fingerprint"]

    async def fake_source(finding, client):
        return "on: pull_request_target\n"

    with patch.object(validation, "make_client", lambda key=None: FakeClient(FakeMessages())), \
            patch.object(main, "_workflow_source", fake_source):
        response = api.post(f"/api/analyses/{analysis_id}/validate", json={"fingerprints": [fp]})
    assert response.status_code == 200
    body = response.json()
    assert body["results"][fp]["verdict"] == "false_positive"
    issue = body["analysis"]["graph"]["nodes"][0]["issues"][0]
    assert issue["ai_validation"]["verdict"] == "false_positive" and "verdict" not in issue
    assert api.get("/api/verdicts", params={"target": "o/r"}).json()[0]["ai_validation"]["severity"] == "low"


def test_validate_endpoint_limits_and_unknown_findings():
    api = TestClient(main.app)
    analysis_id = _store()
    assert api.post(f"/api/analyses/{analysis_id}/validate", json={"fingerprints": []}).status_code == 400
    assert api.post(f"/api/analyses/{analysis_id}/validate", json={"fingerprints": ["x"] * 21}).status_code == 400
    assert api.post(f"/api/analyses/{analysis_id}/validate", json={"fingerprints": ["nope"]}).status_code == 404


def test_validate_endpoint_explains_missing_credentials(monkeypatch):
    api = TestClient(main.app)
    analysis_id = _store()
    fp = api.get(f"/api/analyses/{analysis_id}").json()["graph"]["nodes"][0]["issues"][0]["fingerprint"]
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"):
        monkeypatch.delenv(name, raising=False)

    async def no_source(finding, client):
        return None

    # No credentials anywhere, then a configured profile that does not exist: both are a clear 400.
    for config_dir in ("", "/nonexistent"):
        if config_dir:
            monkeypatch.setenv("ANTHROPIC_CONFIG_DIR", config_dir)
        with patch.object(main, "_workflow_source", no_source), \
                patch.object(validation, "make_client", lambda key=None: validation.anthropic.AsyncAnthropic()):
            response = api.post(f"/api/analyses/{analysis_id}/validate", json={"fingerprints": [fp]})
        assert response.status_code == 400, response.text
        assert "ANTHROPIC_API_KEY" in response.json()["detail"]
