"""Workflows without an explicit permissions block.

With no ``permissions`` key at the workflow or job level, the GITHUB_TOKEN
falls back to the repository default, which is frequently broader than the
workflow needs.
"""
from rules.registry import Rule

RULE = Rule(
    id="missing_permissions",
    severity="low",
    category="Permissions & Access Control",
    locate=["on:"],
)


@RULE.check
def check(workflow):
    if "permissions" in workflow:
        return []  # Explicit top-level permissions present.

    jobs = workflow.get("jobs", {})
    if not isinstance(jobs, dict) or not jobs:
        return []

    # If every job sets its own permissions, the workflow is already explicit.
    if all(isinstance(job, dict) and "permissions" in job for job in jobs.values()):
        return []

    return [RULE.issue(
        "Workflow does not set an explicit 'permissions' block, so the GITHUB_TOKEN uses the repository default, which may grant more access than needed.",
        recommendation="Add an explicit least-privilege 'permissions' block (e.g. 'permissions: {contents: read}') at the workflow level, then widen per job only where required.",
    )]
