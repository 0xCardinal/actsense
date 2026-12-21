"""Export an analysis as SARIF 2.1.0, CSV, LLM-triage JSON or a reviewed-verdict database."""
import csv
import io
import json
from typing import Any, Dict, List

import remediation
from findings import sorted_findings

TOOL_URI = "https://actsense.dev"
SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
FORMATS = {
    "sarif": ("application/sarif+json", "sarif"),
    "csv": ("text/csv", "csv"),
    "llm": ("application/json", "llm.json"),
    "verdicts": ("application/json", "verdicts.json"),
    "json": ("application/json", "json"),
}


def _title(issue_type: str) -> str:
    return issue_type.replace("_", " ").title().replace("Github", "GitHub").replace("Llm", "LLM").replace("Mcp", "MCP") \
        .replace("Ai ", "AI ")


def _verdict(issue: Dict[str, Any]) -> str:
    verdict = (issue.get("verdict") or {}).get("verdict")
    return verdict or "unreviewed"


def to_sarif(analysis: Dict[str, Any]) -> Dict[str, Any]:
    """SARIF 2.1.0 for GitHub code scanning, GitLab SAST and DefectDojo.

    Each rule carries ``security-severity`` (its highest CVSS score in this
    analysis), which is what GitHub code scanning ranks alerts by. Results
    carry their own score and vector, a code flow from attacker source to sink
    to outcome, and the docs page's fix diff.
    """
    findings = sorted_findings(analysis, include_dismissed=False)
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for finding in findings:
        issue = finding["issue"]
        issue_type = str(issue.get("type", "unknown"))
        score = (issue.get("cvss") or {}).get("score", 0.0)
        cwe = remediation.CWE.get(issue_type)
        rule = rules.setdefault(issue_type, {
            "id": issue_type,
            "name": _title(issue_type).replace(" ", ""),
            "shortDescription": {"text": _title(issue_type)},
            "helpUri": f"{remediation.DOCS_SITE}{issue_type}",
            "help": {"text": f"See {remediation.DOCS_SITE}{issue_type}",
                     "markdown": f"[{_title(issue_type)}]({remediation.DOCS_SITE}{issue_type})"},
            "defaultConfiguration": {"level": _LEVEL.get(issue.get("severity"), "warning")},
            "properties": {"security-severity": "0.0",
                           "tags": ["security", "github-actions"] + ([f"external/cwe/cwe-{cwe}"] if cwe else [])},
        })
        if score > float(rule["properties"]["security-severity"]):
            rule["properties"]["security-severity"] = f"{score:.1f}"

        location: Dict[str, Any] = {}
        if finding.get("file"):
            physical: Dict[str, Any] = {"artifactLocation": {"uri": finding["file"], "uriBaseId": "%SRCROOT%"}}
            if issue.get("line_number"):
                physical["region"] = {"startLine": int(issue["line_number"])}
            location["physicalLocation"] = physical
        logical = [{"name": str(finding["node"].get("label") or finding["node"].get("id")),
                    "fullyQualifiedName": str(finding["node"].get("id")), "kind": str(finding["node"].get("type"))}]
        if issue.get("job"):
            logical.append({"name": str(issue["job"]), "kind": "job"})
        location["logicalLocations"] = logical

        result: Dict[str, Any] = {
            "ruleId": issue_type,
            "level": _LEVEL.get(issue.get("severity"), "warning"),
            "message": {"text": str(issue.get("message", ""))},
            "locations": [location],
            "partialFingerprints": {"actsense/v1": str(issue.get("fingerprint", ""))},
            "properties": {
                "severity": issue.get("severity"),
                "security-severity": f"{score:.1f}",
                "cvss": issue.get("cvss"),
                "gates": issue.get("gates", []),
                "verdict": _verdict(issue),
                "recommendation": issue.get("recommendation"),
            },
        }
        if issue.get("original_severity"):
            result["properties"]["original_severity"] = issue["original_severity"]
        path = issue.get("exploit_path")
        if path:
            steps = [{"location": {"message": {"text": f"Source: {path['source']}"}}, "kinds": ["source"]},
                     {"location": {**location, "message": {"text": f"Sink: {path['sink']}"}}, "kinds": ["sink"]}]
            steps += [{"location": {"message": {"text": f"Outcome: {o}"}}, "kinds": ["exit"]} for o in path.get("outcomes", [])]
            result["codeFlows"] = [{"message": {"text": " -> ".join([path["source"], path["sink"], *path.get("outcomes", [])])},
                                    "threadFlows": [{"locations": steps}]}]
        snippet = remediation.fix_snippet(issue_type)
        if snippet:
            result["properties"]["fix_diff" if snippet[0] == "diff" else "fix_example"] = snippet[1]
        results.append(result)

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "actsense", "informationUri": TOOL_URI, "semanticVersion": "1.0.0",
                                "rules": list(rules.values())}},
            "automationDetails": {"id": f"actsense/{analysis.get('repository') or analysis.get('action') or 'inline'}/"},
            "results": results,
            "properties": {"analysis_id": analysis.get("id"), "timestamp": analysis.get("timestamp")},
        }],
    }


CSV_COLUMNS = ["fingerprint", "severity", "original_severity", "cvss_score", "cvss_vector", "type", "file", "line",
               "node", "job", "step", "message", "source", "sink", "outcomes", "gates", "verdict", "verdict_note",
               "dismissed", "docs"]


def to_csv(analysis: Dict[str, Any]) -> str:
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=CSV_COLUMNS)
    writer.writeheader()
    for finding in sorted_findings(analysis):
        issue = finding["issue"]
        path = issue.get("exploit_path") or {}
        cvss = issue.get("cvss") or {}
        writer.writerow({
            "fingerprint": issue.get("fingerprint", ""), "severity": issue.get("severity", ""),
            "original_severity": issue.get("original_severity", ""), "cvss_score": cvss.get("score", ""),
            "cvss_vector": cvss.get("vector", ""), "type": issue.get("type", ""), "file": finding.get("file") or "",
            "line": issue.get("line_number", ""), "node": finding["node"].get("id", ""), "job": issue.get("job") or "",
            "step": issue.get("step") or "", "message": issue.get("message", ""), "source": path.get("source", ""),
            "sink": path.get("sink", ""), "outcomes": "; ".join(path.get("outcomes", [])),
            "gates": "; ".join(f"{g['type']} ({g['strength']})" for g in issue.get("gates", [])),
            "verdict": _verdict(issue), "verdict_note": (issue.get("verdict") or {}).get("note", ""),
            "dismissed": "yes" if issue.get("dismissed") else "",
            "docs": f"{remediation.DOCS_SITE}{issue.get('type', '')}",
        })
    return out.getvalue()


LLM_INSTRUCTIONS = (
    "You are triaging GitHub Actions findings from actsense. For each finding, open the workflow file at 'loc', read "
    "the whole job including its 'if:' conditions, triggers, permissions and environment, and decide whether an "
    "outside attacker can actually reach 'path.source' and drive it to 'path.sink'. Answer per finding with "
    "{id, verdict: true_positive|false_positive, severity, cvss_vector, reason}. 'gates' lists conditions actsense "
    "already found and credited; check whether they really hold."
)


def to_llm(analysis: Dict[str, Any]) -> Dict[str, Any]:
    """Compact JSON for an LLM triage agent: short keys, worst first, ids grouped by severity."""
    items = []
    by_severity: Dict[str, List[str]] = {"critical": [], "high": [], "medium": [], "low": []}
    for finding in sorted_findings(analysis, include_dismissed=False):
        issue = finding["issue"]
        fp = str(issue.get("fingerprint", ""))
        path = issue.get("exploit_path") or {}
        loc = finding.get("file") or finding["node"].get("id")
        if issue.get("line_number"):
            loc = f"{loc}:{issue['line_number']}"
        item = {
            "id": fp, "type": issue.get("type"), "sev": issue.get("severity"),
            "cvss": (issue.get("cvss") or {}).get("score"), "vec": (issue.get("cvss") or {}).get("vector"),
            "loc": loc, "job": issue.get("job"), "step": issue.get("step"), "msg": issue.get("message"),
            "path": {"source": path.get("source"), "sink": path.get("sink"), "outcomes": path.get("outcomes", [])},
        }
        if issue.get("gates"):
            item["gates"] = [f"{g['type']}:{g['strength']}: {g['condition']}" for g in issue["gates"]]
        if issue.get("original_severity"):
            item["rule_sev"] = issue["original_severity"]
        if issue.get("verdict"):
            item["verdict"] = _verdict(issue)
        items.append({k: v for k, v in item.items() if v not in (None, [], "")})
        by_severity.setdefault(str(issue.get("severity")), []).append(fp)
    return {
        "target": analysis.get("repository") or analysis.get("action") or "inline",
        "analysis_id": analysis.get("id"),
        "instructions": LLM_INSTRUCTIONS,
        "counts": {k: len(v) for k, v in by_severity.items()},
        "by_severity": by_severity,
        "findings": items,
    }


def to_verdicts(analysis: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every finding with its review state: the database a triage team keeps between scans."""
    rows = []
    for finding in sorted_findings(analysis):
        issue = finding["issue"]
        verdict = issue.get("verdict") or {}
        rows.append({
            "fingerprint": issue.get("fingerprint"), "type": issue.get("type"), "severity": issue.get("severity"),
            "cvss": (issue.get("cvss") or {}).get("score"), "file": finding.get("file"), "line": issue.get("line_number"),
            "job": issue.get("job"), "message": issue.get("message"), "verdict": _verdict(issue),
            "note": verdict.get("note"), "reviewed_at": verdict.get("at"), "ai_validation": issue.get("ai_validation"),
            "dismissed": issue.get("dismissed"),
        })
    return rows


ORG_FORMATS = {k: FORMATS[k] for k in ("sarif", "csv")}


def to_org_sarif(analyses: List[Dict[str, Any]]) -> Dict[str, Any]:
    """One SARIF log for an org scan: a run per repository, so file paths stay relative to their own repo."""
    runs = []
    for analysis in analyses:
        run = to_sarif(analysis)["runs"][0]
        if analysis.get("repository"):
            run["versionControlProvenance"] = [{"repositoryUri": f"https://github.com/{analysis['repository']}"}]
        runs.append(run)
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": runs}


def to_org_csv(analyses: List[Dict[str, Any]]) -> str:
    """Every repository's CSV rows in one file, with a leading ``repository`` column."""
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["repository", *CSV_COLUMNS])
    for analysis in analyses:
        rows = list(csv.reader(io.StringIO(to_csv(analysis))))[1:]
        for row in rows:
            writer.writerow([analysis.get("repository") or analysis.get("action") or "", *row])
    return out.getvalue()


def export_org(analyses: List[Dict[str, Any]], fmt: str) -> str:
    if fmt == "sarif":
        return json.dumps(to_org_sarif(analyses), indent=2)
    if fmt == "csv":
        return to_org_csv(analyses)
    raise ValueError(f"Unknown org export format '{fmt}'; choose from {sorted(ORG_FORMATS)}")


def export(analysis: Dict[str, Any], fmt: str) -> str:
    if fmt == "sarif":
        return json.dumps(to_sarif(analysis), indent=2)
    if fmt == "csv":
        return to_csv(analysis)
    if fmt == "llm":
        return json.dumps(to_llm(analysis), separators=(",", ":"))
    if fmt == "verdicts":
        return json.dumps(to_verdicts(analysis), indent=2)
    if fmt == "json":
        return json.dumps(analysis, indent=2)
    raise ValueError(f"Unknown export format '{fmt}'; choose from {sorted(FORMATS)}")
