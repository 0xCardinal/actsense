"""Markdown reports: one for a whole analysis, or a ready-to-submit one for a single finding."""
from typing import Any, Dict, List, Optional

import remediation
from exporters import _title
from findings import sorted_findings

_BADGE = {"critical": "🔴 Critical", "high": "🟠 High", "medium": "🟡 Medium", "low": "🟢 Low"}


def _github_url(finding: Dict[str, Any], analysis: Dict[str, Any]) -> Optional[str]:
    repository = analysis.get("repository")
    file = finding.get("file")
    if not repository or not file or file.endswith("/workflows") or file == "inline-workflow.yml":
        return None
    branch = "HEAD"
    for node in analysis.get("graph", {}).get("nodes", []):
        if node.get("type") == "repository":
            metadata = node.get("metadata") or {}
            if metadata.get("source") == "local":
                return None
            branch = metadata.get("default_branch") or branch
    line = finding["issue"].get("line_number")
    return f"https://github.com/{repository}/blob/{branch}/{file}" + (f"#L{line}" if line else "")


def finding_markdown(finding: Dict[str, Any], analysis: Dict[str, Any], heading: str = "##") -> str:
    issue = finding["issue"]
    issue_type = str(issue.get("type", ""))
    cvss = issue.get("cvss") or {}
    path = issue.get("exploit_path") or {}
    lines: List[str] = [f"{heading} {_title(issue_type)}", ""]
    severity = _BADGE.get(issue.get("severity"), str(issue.get("severity")))
    if issue.get("original_severity"):
        severity += f" (rule: {issue['original_severity']}, lowered by gates)"
    lines.append(f"**Severity:** {severity}  ")
    if cvss:
        lines.append(f"**CVSS 3.1:** {cvss.get('score')} ({cvss.get('rating')}) `{cvss.get('vector')}`  ")
    location = finding.get("file") or finding["node"].get("id")
    if issue.get("line_number"):
        location = f"{location}:{issue['line_number']}"
    url = _github_url(finding, analysis)
    lines.append(f"**Location:** {f'[{location}]({url})' if url else f'`{location}`'}"
                 + (f", job `{issue['job']}`" if issue.get("job") else "")
                 + (f", step `{issue['step']}`" if issue.get("step") and issue.get("step") != "unnamed" else "") + "  ")
    if issue.get("fingerprint"):
        lines.append(f"**Fingerprint:** `{issue['fingerprint']}`")
    lines += ["", str(issue.get("message", "")), ""]

    if path:
        lines += ["### Exploit path", "",
                  f"{path.get('source')} → {path.get('sink')} → {', '.join(path.get('outcomes') or ['(no outcome found)'])}", ""]
        if path.get("secrets"):
            lines.append(f"Secrets in reach: {', '.join(f'`{s}`' for s in path['secrets'])}")
        if path.get("write_scopes"):
            lines.append(f"Token write scopes: {', '.join(f'`{s}`' for s in path['write_scopes'])}")
        lines.append("")
    if issue.get("gates"):
        lines += ["### Gates", ""]
        lines += [f"- **{g['type']}** ({g['strength']}) `{g['condition']}`: {g['note']}" for g in issue["gates"]]
        lines.append("")

    poc = remediation.proof_of_concept(issue)
    if poc:
        lines += ["### Proof of concept", "",
                  "Harmless canary; it only prints or requests, so nothing needs cleaning up afterwards.", "",
                  f"- **Vector:** {poc['vector']}", f"- **Steps:** {poc['steps']}", f"- **Expect:** {poc['expect']}", "",
                  "```text", poc["payload"], "```", ""]
    rotation = remediation.rotation_url(issue)
    if rotation:
        lines += ["### Rotate the credential", "", f"Revoke and replace it at {rotation}, then remove it from the file "
                  "and its history.", ""]
    snippet = remediation.fix_snippet(issue_type)
    lines += ["### Fix", "", str(issue.get("recommendation", "")).strip(), ""]
    if snippet:
        lines += [f"```{snippet[0]}", snippet[1], "```", ""]
    refs = remediation.references(issue_type)
    if refs:
        lines += ["### References", ""] + [f"- [{r['title']}]({r['url']})" for r in refs] + [""]
    return "\n".join(lines)


def analysis_markdown(analysis: Dict[str, Any], fingerprint: Optional[str] = None,
                      include_dismissed: bool = False) -> str:
    """The whole analysis, worst first; or one finding when ``fingerprint`` is given."""
    findings = sorted_findings(analysis, include_dismissed=include_dismissed or bool(fingerprint))
    target = analysis.get("repository") or analysis.get("action") or "inline workflow"
    if fingerprint:
        match = next((f for f in findings if f["issue"].get("fingerprint") == fingerprint), None)
        if not match:
            raise KeyError(fingerprint)
        return f"# {_title(str(match['issue'].get('type')))} in {target}\n\n" + finding_markdown(match, analysis, "##") \
            .split("\n", 2)[2]

    counts: Dict[str, int] = {}
    for f in findings:
        counts[f["issue"].get("severity", "low")] = counts.get(f["issue"].get("severity", "low"), 0) + 1
    lines = [f"# actsense report: {target}", "",
             f"Analysis `{analysis.get('id')}` from {analysis.get('timestamp', 'an unknown time')}.", "",
             "| Severity | Findings |", "| --- | --- |"]
    lines += [f"| {_BADGE[s]} | {counts.get(s, 0)} |" for s in ("critical", "high", "medium", "low")]
    drift = analysis.get("drift")
    if drift:
        c = drift.get("counts", {})
        lines += ["", f"Since the previous scan: {c.get('new', 0)} new, {c.get('fixed', 0)} fixed, "
                      f"{c.get('severity_changed', 0)} changed severity, {c.get('persistent', 0)} unchanged."]
    lines += ["", "## Findings", ""]
    for f in findings:
        issue = f["issue"]
        lines.append(f"- {_BADGE.get(issue.get('severity'), '')} **{_title(str(issue.get('type')))}** "
                     f"({(issue.get('cvss') or {}).get('score', '-')}): {issue.get('message', '')}")
    lines.append("")
    for f in findings:
        lines += [finding_markdown(f, analysis, "##"), "---", ""]
    return "\n".join(lines)
