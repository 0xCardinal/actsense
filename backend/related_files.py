"""Other workflow files in an analysis that a finding depends on, with the lines that connect them.

A finding sits in one file, but what makes it reachable or what it reaches can
live in another:

* ``workflow_run``: this workflow runs after another one finishes; who can
  start that one (and what it uploads) decides who reaches this one.
* reusable workflows: a workflow called with ``workflow_call`` is started by
  its callers, with the inputs and secrets they pass; a job that calls one
  hands over its secrets.
* actions: a finding on an action reaches the repository through the workflow
  lines that use it.

Only files whose source the analysis stored (repository workflows) are shown.
"""
import re
from typing import Any, Dict, List, Optional

import yaml

from rules.github_actions.helpers.triggers import UNTRUSTED_EVENTS
from rules.github_actions.helpers.workflow import iter_jobs, on_events

LINK_LABEL = {"trigger": "Trigger", "link": "Link", "artifact": "Artifact", "secret": "Secret"}


def _norm(path: Optional[str]) -> str:
    path = str(path or "")
    return path[2:] if path.startswith("./") else path


def _load(content: Optional[str]) -> Dict[str, Any]:
    try:
        data = yaml.safe_load(content) if content else None
    except yaml.YAMLError:
        return {}
    if isinstance(data, dict) and True in data and "on" not in data:
        data["on"] = data.pop(True)
    return data if isinstance(data, dict) else {}


def _workflows(analysis: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Workflow nodes with stored source, parsed once."""
    out = []
    for node in analysis.get("graph", {}).get("nodes", []):
        metadata = node.get("metadata") or {}
        if node.get("type") == "workflow" and metadata.get("content"):
            out.append({"node": node, "path": metadata.get("path"), "content": metadata["content"],
                        "lines": metadata["content"].split("\n"), "data": _load(metadata["content"])})
    return out


def _marks(lines: List[str], pattern: str, role: str, note: Optional[str] = None, limit: int = 6) -> List[Dict[str, Any]]:
    regex = re.compile(pattern)
    found = [{"line": i + 1, "role": role, "label": LINK_LABEL[role]} for i, l in enumerate(lines) if regex.search(l)][:limit]
    if found and note:
        found[-1]["note"] = note
    return found


def _on_block(lines: List[str], note: str) -> List[Dict[str, Any]]:
    start = next((i for i, l in enumerate(lines) if re.match(r'^["\']?(on|true)["\']?\s*:', l)), None)
    if start is None:
        return []
    block = [start]
    for i in range(start + 1, min(len(lines), start + 14)):
        if lines[i].strip() and not lines[i].startswith((" ", "\t")):
            break
        if lines[i].strip():
            block.append(i)
    items = [{"line": i + 1, "role": "trigger", "label": LINK_LABEL["trigger"]} for i in block]
    items[-1]["note"] = note
    return items


def _entry(wf: Dict[str, Any], relation: str, summary: str, involved: List[Dict[str, Any]]) -> Dict[str, Any]:
    seen = {}
    for item in involved:
        seen.setdefault(item["line"], item)
    return {"file": wf["path"], "node": wf["node"].get("id"), "relation": relation, "summary": summary,
            "source": wf["content"], "involved": [seen[k] for k in sorted(seen)]}


def related_files(analysis: Dict[str, Any], node: Dict[str, Any], issue: Dict[str, Any]) -> List[Dict[str, Any]]:
    workflows = _workflows(analysis)
    if not workflows:
        return []
    here = next((w for w in workflows if w["node"].get("id") == node.get("id")), None)
    related: List[Dict[str, Any]] = []

    if here:
        events = on_events(here["data"])
        here_path = _norm(here["path"])

        # Started by another workflow finishing.
        names = (events.get("workflow_run") or {}).get("workflows") or []
        names = [names] if isinstance(names, str) else names
        for wf in workflows:
            if wf is here or wf["data"].get("name") not in names:
                continue
            outsider = sorted(set(on_events(wf["data"])) & UNTRUSTED_EVENTS)
            summary = (f"{here['node'].get('label')} runs when this workflow finishes. "
                       + (f"This one starts on {', '.join(outsider)}, so whoever can start it also starts the next one, "
                          "and anything it uploads is read there." if outsider else
                          "This one needs write access to start, which limits who reaches the next one."))
            involved = _on_block(wf["lines"], "Who can start this decides who reaches the workflow that runs after it.")
            involved += _marks(wf["lines"], r"actions/upload-artifact", "artifact",
                               "Uploaded here; the workflow that runs after this one can download it.")
            related.append(_entry(wf, "Triggered by", summary, involved))

        # Called as a reusable workflow.
        if "workflow_call" in events and here_path:
            for wf in workflows:
                if wf is here:
                    continue
                for job_name, job in iter_jobs(wf["data"]):
                    uses = str(job.get("uses", ""))
                    if not uses.startswith("./") or uses[2:].split("@")[0] != here_path:
                        continue
                    secrets = job.get("secrets")
                    summary = (f"Job '{job_name}' calls this workflow"
                               + (" and passes all its secrets (secrets: inherit)" if secrets == "inherit" else "")
                               + ". The caller's trigger decides who can start it.")
                    involved = _on_block(wf["lines"], "The caller's trigger is what starts the called workflow.")
                    involved += _marks(wf["lines"], re.escape(uses), "link", "Calls the workflow this finding is in.")
                    involved += _marks(wf["lines"], r"^\s*secrets\s*:", "secret", "Secrets handed to the called workflow.")
                    related.append(_entry(wf, "Called by", summary, involved))

        # Calls a reusable workflow in this repository.
        job = dict(iter_jobs(here["data"])).get(issue.get("job")) if issue.get("job") else None
        uses = str((job or {}).get("uses", ""))
        if uses.startswith("./"):
            target = uses[2:].split("@")[0]
            callee = next((w for w in workflows if _norm(w["path"]) == target), None)
            if callee:
                involved = _on_block(callee["lines"], "Declared as reusable; it runs with what the caller passes.")
                involved += _marks(callee["lines"], r"secrets\.[A-Za-z0-9_]+", "secret", "Secrets this workflow uses.")
                related.append(_entry(callee, "Calls", f"Job '{issue.get('job')}' runs this workflow.", involved))

    # A finding on an action reaches the repository through the workflows that use it.
    elif node.get("type") in ("action", "composite_action", "docker_action", "javascript_action", "reusable_workflow"):
        ref = str(node.get("id") or "")
        base = ref.split("@")[0]
        if base:
            for wf in workflows:
                marks = _marks(wf["lines"], rf"uses:\s*['\"]?{re.escape(base)}(@|['\"]?\s*$)", "link",
                               "This step runs the action the finding is about.")
                if marks:
                    related.append(_entry(wf, "Used by", f"This workflow uses {ref}.", marks))
    return related
