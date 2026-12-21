"""Work out what the GITHUB_TOKEN is allowed to do."""
from typing import Any, Dict


def effective_permissions(workflow: Dict[str, Any], job: Dict[str, Any]) -> Any:
    """Job-level ``permissions`` replace workflow-level ones entirely when present."""
    if isinstance(job, dict) and "permissions" in job:
        return job.get("permissions")
    return workflow.get("permissions")


def permissions_include_write(permissions: Any) -> bool:
    if permissions == "write-all":
        return True
    return isinstance(permissions, dict) and any(v == "write" for v in permissions.values())
