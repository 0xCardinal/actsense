import copy
import csv
import io
import json

import yaml
from fastapi.testclient import TestClient
from unittest.mock import patch

import exporters
import main
import remediation
import reports
from dismissals import apply_dismissals
from graph_builder import GraphBuilder
from security_auditor import SecurityAuditor

WORKFLOW = """on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: echo "${{ github.event.pull_request.title }}"
        env:
          TOKEN: ${{ secrets.NPM_TOKEN }}
"""


async def _analysis():
    issues = await SecurityAuditor.audit_workflow(yaml.safe_load(WORKFLOW.replace("on:", "'on':", 1)), WORKFLOW)
    graph = GraphBuilder()
    graph.add_node("o/r", "o/r", "repository", {"default_branch": "main"})
    graph.add_node("o/r:pr.yml", "pr.yml", "workflow", {"path": ".github/workflows/pr.yml"})
    graph.add_edge("o/r", "o/r:pr.yml", "contains")
    graph.add_issues_to_node("o/r:pr.yml", issues)
    apply_dismissals(graph.nodes.values(), {})
    return {"id": "abc", "timestamp": "2026-10-15T00:00:00", "repository": "o/r", "action": None,
            "graph": graph.get_graph_data(), "statistics": graph.get_statistics()}


async def test_sarif_has_rules_scores_locations_and_code_flows():
    sarif = exporters.to_sarif(await _analysis())
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert "insecure_pull_request_target" in rules
    assert float(rules["insecure_pull_request_target"]["properties"]["security-severity"]) >= 9.0
    assert "external/cwe/cwe-829" in rules["insecure_pull_request_target"]["properties"]["tags"]
    result = next(r for r in run["results"] if r["ruleId"] == "insecure_pull_request_target")
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == ".github/workflows/pr.yml" and location["region"]["startLine"] == 8
    assert result["level"] == "error" and result["partialFingerprints"]["actsense/v1"]
    flow = result["codeFlows"][0]["threadFlows"][0]["locations"]
    assert flow[0]["kinds"] == ["source"] and flow[1]["kinds"] == ["sink"]
    assert "Secret leakage" in [loc["location"]["message"]["text"].removeprefix("Outcome: ") for loc in flow[2:]]
    assert "pull_request" in result["properties"]["fix_example"]


async def test_dismissed_findings_stay_out_of_sarif_and_llm_but_in_csv():
    analysis = await _analysis()
    first = analysis["graph"]["nodes"][1]["issues"][0]
    first["dismissed"] = {"reason": "x"}
    sarif_ids = {r["partialFingerprints"]["actsense/v1"] for r in exporters.to_sarif(analysis)["runs"][0]["results"]}
    assert first["fingerprint"] not in sarif_ids
    assert first["fingerprint"] not in {f["id"] for f in exporters.to_llm(analysis)["findings"]}
    rows = list(csv.DictReader(io.StringIO(exporters.to_csv(analysis))))
    assert any(r["fingerprint"] == first["fingerprint"] and r["dismissed"] == "yes" for r in rows)


async def test_llm_export_is_compact_and_grouped():
    llm = exporters.to_llm(await _analysis())
    assert llm["target"] == "o/r" and "instructions" in llm
    ids = [f["id"] for f in llm["findings"]]
    assert sorted(sum(llm["by_severity"].values(), [])) == sorted(ids)
    worst = llm["findings"][0]
    assert worst["cvss"] == max(f["cvss"] for f in llm["findings"])
    assert worst["loc"].startswith(".github/workflows/pr.yml:")


async def test_markdown_report_and_single_finding_report():
    analysis = await _analysis()
    text = reports.analysis_markdown(analysis)
    assert text.startswith("# actsense report: o/r") and "### Exploit path" in text and "### Proof of concept" in text
    assert "https://github.com/o/r/blob/main/.github/workflows/pr.yml#L8" in text
    fp = next(i["fingerprint"] for i in analysis["graph"]["nodes"][1]["issues"] if i["type"] == "insecure_pull_request_target")
    one = reports.analysis_markdown(analysis, fingerprint=fp)
    assert one.startswith("# Insecure Pull Request Target in o/r") and "ACTSENSE_POC" in one and "```yaml" in one


def test_remediation_reads_docs_and_maps_advisories():
    assert remediation.fix_diff("cache_poisoning").startswith("-name: PR Build")
    refs = remediation.references("unpinned_version")
    assert refs[0]["url"] == "https://actsense.dev/vulnerabilities/unpinned_version"
    assert any(r["id"] == "CVE-2025-30066" for r in refs) and any(r["id"] == "CWE-829" for r in refs)
    assert remediation.fix_diff("does_not_exist") is None
    assert remediation.rotation_url({"evidence": {"detector": "AWS"}}).startswith("https://console.aws.amazon.com")
    branch = remediation.proof_of_concept({"type": "shell_injection", "evidence": {"untrusted_contexts": ["github.head_ref"]}})
    assert branch["vector"] == "Branch name" and " " not in branch["payload"] and "*" not in branch["payload"]
    assert remediation.proof_of_concept({"type": "no_hash_pinning"}) is None


async def test_export_report_and_drift_endpoints():
    api = TestClient(main.app)
    analysis = await _analysis()
    first = main.storage.save_analysis("o/r", None, copy.deepcopy(analysis["graph"]), analysis["statistics"])
    for fmt in exporters.FORMATS:
        response = api.get(f"/api/analyses/{first}/export", params={"format": fmt})
        assert response.status_code == 200, fmt
        assert "attachment" in response.headers["content-disposition"]
    assert json.loads(api.get(f"/api/analyses/{first}/export").text)["version"] == "2.1.0"
    assert api.get(f"/api/analyses/{first}/export", params={"format": "pdf"}).status_code == 400
    report = api.get(f"/api/analyses/{first}/report")
    assert report.status_code == 200 and report.text.startswith("# actsense report")
    assert api.get(f"/api/analyses/{first}/report", params={"fingerprint": "nope"}).status_code == 404

    graph = copy.deepcopy(analysis["graph"])
    graph["nodes"][1]["issues"] = graph["nodes"][1]["issues"][1:]
    second = main.storage.save_analysis("o/r", None, graph, analysis["statistics"])
    drift = api.get(f"/api/analyses/{second}/drift", params={"against": first}).json()
    assert drift["counts"]["fixed"] == 1 and drift["fixed"][0]["status"] == "fixed"
    other = main.storage.save_analysis("x/y", None, graph, analysis["statistics"])
    assert api.get(f"/api/analyses/{other}/drift", params={"against": first}).status_code == 400


async def test_recheck_reaudits_and_archives_what_was_fixed():
    api = TestClient(main.app)
    analysis = await _analysis()
    old = main.storage.save_analysis("o/r", None, copy.deepcopy(analysis["graph"]), analysis["statistics"])

    async def fake_audit_repository(client, owner, repo, graph, *args, **kwargs):
        graph.add_node("o/r", "o/r", "repository", {})
        graph.add_node("o/r:pr.yml", "pr.yml", "workflow", {"path": ".github/workflows/pr.yml"})

    with patch.object(main, "audit_repository", fake_audit_repository):
        response = api.post(f"/api/analyses/{old}/recheck", json={})
    assert response.status_code == 200
    result = response.json()
    assert result["drift"]["against"] == old
    assert result["drift"]["counts"]["fixed"] == len({i["fingerprint"] for i in analysis["graph"]["nodes"][1]["issues"]})
    assert {a["status"] for a in result["archived"]} == {"fixed"}
    stored = api.get(f"/api/analyses/{result['id']}").json()
    assert stored["archived"] == result["archived"]
    assert api.post("/api/analyses/missing/recheck", json={}).status_code == 404


async def test_finding_detail_endpoint():
    api = TestClient(main.app)
    analysis = await _analysis()
    stored = main.storage.save_analysis("o/r", None, copy.deepcopy(analysis["graph"]), analysis["statistics"])
    issue = next(i for i in analysis["graph"]["nodes"][1]["issues"] if i["type"] == "insecure_pull_request_target")
    detail = api.get(f"/api/analyses/{stored}/findings/{issue['fingerprint']}").json()
    assert detail["issue"]["type"] == "insecure_pull_request_target"
    assert detail["file"] == ".github/workflows/pr.yml"
    assert detail["github_url"] == "https://github.com/o/r/blob/main/.github/workflows/pr.yml#L8"
    assert detail["description"].startswith("pull_request_target") or len(detail["description"]) > 40
    assert detail["proof_of_concept"]["vector"] == "Fork pull request"
    assert detail["fix"]["language"] == "yaml" and detail["references"][0]["id"] == "actsense"
    assert api.get(f"/api/analyses/{stored}/findings/nope").status_code == 404
