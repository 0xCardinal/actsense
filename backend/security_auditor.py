"""Run the registered GitHub Actions rules over workflows, actions and repositories.

The checks themselves live in ``rules/github_actions/checks``, one file per
issue type; see ``rules/registry.py`` for how they are declared.
"""
from itertools import groupby
from typing import Any, Callable, Dict, List, Optional

from exploitability import enrich_all
from github_client import GitHubClient
from rules.registry import rules_for, run_rules_sync


class SecurityAuditor:
    @staticmethod
    def _normalize_workflow(workflow: Any) -> Dict[str, Any]:
        """Coerce a parsed workflow into a well-shaped dict so malformed but
        valid YAML (e.g. ``jobs: null``, ``jobs: [..]``, non-dict jobs/steps,
        or a non-standard ``on:``) cannot crash the individual checks. Valid
        workflows pass through unchanged."""
        if not isinstance(workflow, dict):
            return {}
        out = dict(workflow)

        on = out.get("on")
        if "on" in out and not isinstance(on, (dict, list, str)):
            out.pop("on", None)

        jobs = out.get("jobs")
        if isinstance(jobs, dict):
            norm_jobs = {}
            for name, job in jobs.items():
                if not isinstance(job, dict):
                    continue
                job = dict(job)
                if "steps" in job:
                    steps = job.get("steps")
                    job["steps"] = [st for st in steps if isinstance(st, dict)] if isinstance(steps, list) else []
                norm_jobs[name] = job
            out["jobs"] = norm_jobs
        elif "jobs" in out:
            # jobs present but null / list / string -> coerce to empty mapping
            out["jobs"] = {}
        return out

    @staticmethod
    async def audit_workflow(workflow: Dict[str, Any], content: Optional[str] = None, client: Optional[GitHubClient] = None, current_repo: Optional[str] = None, is_public_repo: bool = False, log_fn: Optional[Callable[[str], None]] = None) -> List[Dict[str, Any]]:
        """Audit a workflow file. ``content`` (the raw YAML) gives issues line numbers; ``client`` enables the API-backed checks."""
        _log = log_fn or (lambda _: None)
        normalized = SecurityAuditor._normalize_workflow(workflow)
        inputs = {
            # Normalize malformed shapes up front so no individual check can
            # crash on adversarial or hand-broken workflow files.
            "workflow": normalized,
            "content": content,
            "client": client,
            "current_repo": current_repo,
            "is_public_repo": is_public_repo,
        }
        issues: List[Dict[str, Any]] = []
        by_category = sorted(rules_for("workflow"), key=lambda rule: rule.category)
        for category, rules in groupby(by_category, key=lambda rule: rule.category):
            _log(f"  Checking {category.lower()}")
            for rule in rules:
                issues.extend(await rule.run("workflow", inputs))
        # Gates, exploit path and CVSS need the whole workflow, so they are added here, not by each rule.
        enrich_all(issues, normalized)
        return issues

    @staticmethod
    def audit_action(action_ref: str, action_yml: Optional[Dict[str, Any]] = None, action_content: Optional[str] = None, dockerfile_content: Optional[str] = None) -> List[Dict[str, Any]]:
        """Audit an action reference and, when available, its action.yml, entry point source and Dockerfile."""
        issues = run_rules_sync(
            "action",
            action_ref=action_ref,
            action_yml=action_yml,
            action_content=action_content,
            dockerfile_content=dockerfile_content,
        )
        enrich_all(issues)
        return issues

    @staticmethod
    def audit_repository(workflow_actions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Audit what a repository's workflows have in common.

        ``workflow_actions``: [{"workflow_name", "workflow_path", "workflow" (the parsed file),
        "actions": ["owner/repo@ref", ...]}].
        """
        issues = run_rules_sync("repository", workflow_actions=workflow_actions)
        enrich_all(issues)
        return issues
