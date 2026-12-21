"""Read the findings of a stored analysis as one flat list, with where each one is."""
from typing import Any, Dict, Iterator, List, Optional

from dismissals import MIRROR_NODE_TYPES


def _location(node: Dict[str, Any], repository: Optional[str]) -> Dict[str, Any]:
    metadata = node.get("metadata", {}) or {}
    node_type = node.get("type")
    if node_type == "workflow" and metadata.get("path") and metadata.get("path") != "inline":
        return {"file": metadata["path"], "repository": repository}
    if node_type == "workflow":
        return {"file": "inline-workflow.yml", "repository": None}
    if node_type == "repository":
        return {"file": ".github/workflows", "repository": node.get("id")}
    return {"file": None, "repository": None, "component": node.get("id")}


def iter_findings(analysis: Dict[str, Any], include_dismissed: bool = True) -> Iterator[Dict[str, Any]]:
    """Each finding once (mirrors onto package/image nodes are skipped), with its node and location."""
    graph = analysis.get("graph", {}) or {}
    repository = analysis.get("repository")
    seen = set()
    nodes = sorted(graph.get("nodes", []), key=lambda n: n.get("type") in MIRROR_NODE_TYPES)
    for node in nodes:
        for issue in node.get("issues", []) or []:
            key = issue.get("fingerprint") or id(issue)
            if key in seen:
                continue
            seen.add(key)
            if issue.get("dismissed") and not include_dismissed:
                continue
            yield {"node": node, "issue": issue, **_location(node, repository)}


def sort_key(finding: Dict[str, Any]):
    issue = finding["issue"]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return (-(issue.get("cvss") or {}).get("score", 0), order.get(issue.get("severity"), 4), str(issue.get("type")))


def sorted_findings(analysis: Dict[str, Any], include_dismissed: bool = True) -> List[Dict[str, Any]]:
    return sorted(iter_findings(analysis, include_dismissed), key=sort_key)
