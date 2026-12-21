"""Compare two scans of the same target: what is new, still there, fixed, or changed severity.

Findings are matched by fingerprint (dismissals.fingerprint), which leaves out
severity and line numbers, so a finding that moved or was re-rated is the same
finding. A finding that is gone is ``fixed`` when the file or component it was
on is still in the new scan, and ``deleted`` when that is gone too.
"""
import datetime
from typing import Any, Dict, List, Optional

from findings import iter_findings

NEW, PERSISTENT, SEVERITY_CHANGED, FIXED, DELETED = "new", "persistent", "severity_changed", "fixed", "deleted"


def _by_fingerprint(analysis: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {f["issue"]["fingerprint"]: f for f in iter_findings(analysis) if f["issue"].get("fingerprint")}


def compare(previous: Optional[Dict[str, Any]], current: Dict[str, Any]) -> Dict[str, Any]:
    """Drift from ``previous`` to ``current``; tags each current issue with ``drift`` (in place)."""
    now = _by_fingerprint(current)
    before = _by_fingerprint(previous) if previous else {}
    node_ids = {n.get("id") for n in current.get("graph", {}).get("nodes", [])}
    result: Dict[str, List[Any]] = {NEW: [], PERSISTENT: [], SEVERITY_CHANGED: [], FIXED: []}

    for fp, finding in now.items():
        issue = finding["issue"]
        old = before.get(fp)
        if previous is None:
            issue.pop("drift", None)
            continue
        if old is None:
            status = NEW
        elif old["issue"].get("severity") != issue.get("severity"):
            status = SEVERITY_CHANGED
            result[SEVERITY_CHANGED].append({"fingerprint": fp, "type": issue.get("type"),
                                             "from": old["issue"].get("severity"), "to": issue.get("severity")})
        else:
            status = PERSISTENT
        issue["drift"] = status
        if status != SEVERITY_CHANGED:
            result[status].append(fp)

    for fp, finding in before.items():
        if fp in now:
            continue
        node_id = finding["node"].get("id")
        result[FIXED].append({
            "fingerprint": fp, "status": FIXED if node_id in node_ids else DELETED, "node": node_id,
            "type": finding["issue"].get("type"), "severity": finding["issue"].get("severity"),
            "message": finding["issue"].get("message"), "file": finding.get("file"),
            "line_number": finding["issue"].get("line_number"),
        })

    return {
        "against": previous.get("id") if previous else None,
        "against_timestamp": previous.get("timestamp") if previous else None,
        "counts": {NEW: len(result[NEW]), PERSISTENT: len(result[PERSISTENT]),
                   SEVERITY_CHANGED: len(result[SEVERITY_CHANGED]), FIXED: len(result[FIXED])},
        **result,
    }


def carry_archive(previous: Optional[Dict[str, Any]], current: Dict[str, Any], drift: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Findings no longer live: the previous scan's archive (minus any that came back) plus those just fixed."""
    live = set(_by_fingerprint(current))
    archived_at = current.get("timestamp") or datetime.datetime.now(datetime.UTC).isoformat()
    archive = [a for a in (previous or {}).get("archived", []) if a.get("fingerprint") not in live]
    known = {a.get("fingerprint") for a in archive}
    for item in drift.get(FIXED, []):
        if item["fingerprint"] not in known:
            archive.append({**item, "archived_at": archived_at, "last_seen_in": drift.get("against")})
    return archive
