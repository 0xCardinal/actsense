"""Read action references (``uses:``) and ``action.yml`` files."""
import re
from typing import Any, Callable, Dict, List, Optional, Set

from config_loader import get_trusted_publishers
from rules.github_actions.helpers.workflow import iter_steps


def collect_action_refs(workflow: Dict[str, Any]) -> Set[str]:
    """Every ``owner/repo@ref`` used anywhere in the workflow, steps and reusable-workflow jobs alike."""
    refs: Set[str] = set()

    def walk(value):
        if isinstance(value, dict):
            uses = value.get("uses", "") if "uses" in value else None
            if isinstance(uses, str) and "/" in uses and "@" in uses:
                refs.add(uses)
            for v in value.values():
                walk(v)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(workflow)
    return refs


def action_display_name(action_ref: str) -> str:
    """The last path segment of an action, without its ref ("actions/checkout@v4" -> "checkout")."""
    return action_ref.split("@")[0].split("/")[-1] if "@" in action_ref else action_ref


def is_branch_ref(ref: str) -> bool:
    """Whether a ref looks like a branch rather than a version tag or commit SHA."""
    return not ref.startswith("v") and len(ref) < 7 and not re.match(r'^[a-f0-9]{7,}$', ref)


def is_untrusted_action(uses: Any) -> bool:
    """Whether ``uses`` names an action outside the configured trusted publishers.

    Local actions (``./``) are the repository's own code and Docker images are
    not publisher-scoped, so neither counts as untrusted.
    """
    if not isinstance(uses, str) or not uses or uses.startswith(("./", "docker://")):
        return False
    return not any(uses.lower().startswith(t.lower()) for t in get_trusted_publishers())


def third_party_steps(workflow: Dict[str, Any]) -> Set[tuple]:
    """(uses, owner, job_name, step_name) for every step action from a publisher that is not trusted."""
    trusted = {p.rstrip("/") for p in get_trusted_publishers()}
    found = set()
    for job_name, step in iter_steps(workflow):
        uses = step.get("uses", "")
        if isinstance(uses, str) and "/" in uses and "@" in uses and not uses.startswith(("./", "docker://")):
            action_part = uses.split("@")[0]
            if "/" not in action_part:
                continue
            owner = action_part.split("/")[0]
            if owner.lower() not in trusted:
                found.add((uses, owner, job_name, step.get("name", "unnamed")))
    return found


def action_runs(action_yml: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """The ``runs:`` block of an action.yml, or {} when there is none."""
    runs = (action_yml or {}).get("runs") if isinstance(action_yml, dict) else None
    return runs if isinstance(runs, dict) else {}


def composite_workflow(action_yml: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """A composite action's steps wrapped as a one-job workflow, or None for other actions.

    Composite ``run:`` steps are shell scripts exactly like workflow steps and
    are just as injectable, so step-level workflow checks run over this.
    """
    runs = action_runs(action_yml)
    steps = runs.get("steps")
    if runs.get("using") != "composite" or not isinstance(steps, list):
        return None
    return {"jobs": {"composite": {"steps": [st for st in steps if isinstance(st, dict)]}}}


def composite_issues(action_ref: str, issues: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Attribute issues found in a composite action's steps to the action rather than a job."""
    for issue in issues:
        issue["action"] = action_ref
        if issue.get("job") == "composite":
            issue["job"] = None
            if isinstance(issue.get("message"), str):
                issue["message"] = issue["message"].replace("Job 'composite'", "Composite action")
    return issues


def check_composite_steps(check: Callable[[Dict[str, Any]], List[Dict[str, Any]]],
                          action_yml: Optional[Dict[str, Any]], action_ref: str) -> List[Dict[str, Any]]:
    """Run a workflow ``check`` over a composite action's steps."""
    workflow = composite_workflow(action_yml)
    if workflow is None:
        return []
    return composite_issues(action_ref, check(workflow))
