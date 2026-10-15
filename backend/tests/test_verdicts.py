import copy

import pytest
from fastapi.testclient import TestClient

import main
from graph_builder import GraphBuilder
from verdicts import VerdictStore, apply_verdicts


def test_store_sets_clears_and_keeps_ai_validation_apart(tmp_path):
    store = VerdictStore(str(tmp_path / "v.json"))
    store.set_verdict("o/r", ["a", "b"], "false_positive", "gated by environment")
    store.set_ai_validation("o/r", "a", {"verdict": "false_positive", "reasoning": "r"})
    assert store.get("o/r")["b"]["verdict"]["note"] == "gated by environment"
    assert store.clear_verdict("o/r", ["a", "b"]) == 2
    assert set(store.get("o/r")) == {"a"} and "verdict" not in store.get("o/r")["a"]
    with pytest.raises(ValueError):
        store.set_verdict("o/r", ["a"], "maybe")


def test_apply_verdicts_tags_and_untags():
    nodes = [{"issues": [{"fingerprint": "a", "verdict": {"verdict": "true_positive"}}, {"fingerprint": "b"}]}]
    apply_verdicts(nodes, {"b": {"verdict": {"verdict": "false_positive"}}})
    assert "verdict" not in nodes[0]["issues"][0]
    assert nodes[0]["issues"][1]["verdict"]["verdict"] == "false_positive"


def _store(repository="o/r"):
    graph = GraphBuilder()
    graph.add_node("o/r:ci.yml", "ci.yml", "workflow", {"path": ".github/workflows/ci.yml"})
    graph.add_issues_to_node("o/r:ci.yml", [
        {"type": "shell_injection", "severity": "critical", "message": "one", "job": "a"},
        {"type": "unpinned_version", "severity": "high", "message": "two"},
    ])
    data = graph.get_graph_data()
    return main.storage.save_analysis(repository=repository, action=None, graph_data=copy.deepcopy(data),
                                      statistics=graph.get_statistics())


def test_bulk_verdict_api_and_statistics():
    api = TestClient(main.app)
    analysis_id = _store()
    analysis = api.get(f"/api/analyses/{analysis_id}").json()
    fps = [i["fingerprint"] for i in analysis["graph"]["nodes"][0]["issues"]]
    assert analysis["statistics"]["verdict_counts"] == {"true_positive": 0, "false_positive": 0, "unreviewed": 2}

    updated = api.post(f"/api/analyses/{analysis_id}/verdicts",
                       json={"fingerprints": fps, "verdict": "true_positive", "note": "reproduced"}).json()
    assert {i["verdict"]["verdict"] for i in updated["graph"]["nodes"][0]["issues"]} == {"true_positive"}
    assert updated["statistics"]["verdict_counts"]["true_positive"] == 2
    assert len(api.get("/api/verdicts", params={"target": "o/r"}).json()) == 2

    # Verdicts follow the finding into later analyses of the same target.
    later = api.get(f"/api/analyses/{_store()}").json()
    assert all(i.get("verdict") for i in later["graph"]["nodes"][0]["issues"])

    cleared = api.post(f"/api/analyses/{analysis_id}/verdicts", json={"fingerprints": fps[:1], "verdict": None}).json()
    assert cleared["statistics"]["verdict_counts"]["unreviewed"] == 1


def test_verdict_api_rejects_bad_input():
    api = TestClient(main.app)
    analysis_id = _store()
    assert api.post(f"/api/analyses/{analysis_id}/verdicts", json={"fingerprints": ["nope"], "verdict": "true_positive"}).status_code == 404
    fp = api.get(f"/api/analyses/{analysis_id}").json()["graph"]["nodes"][0]["issues"][0]["fingerprint"]
    assert api.post(f"/api/analyses/{analysis_id}/verdicts", json={"fingerprints": [fp], "verdict": "maybe"}).status_code == 400
