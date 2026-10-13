"""Read a job's ``runs-on`` value."""
from typing import Any, List


def runner_labels(runs_on: Any) -> List[str]:
    """Flatten ``runs-on`` (string, list, or ``{group, labels}`` mapping) to lowercase labels."""
    if isinstance(runs_on, str):
        return [runs_on.lower()]
    if isinstance(runs_on, list):
        return [str(r).lower() for r in runs_on]
    if isinstance(runs_on, dict):
        labels = runs_on.get("labels", [])
        labels = [labels] if isinstance(labels, str) else (labels if isinstance(labels, list) else [])
        group = runs_on.get("group")
        return [str(label).lower() for label in labels] + ([f"group:{str(group).lower()}"] if group else [])
    return []


def is_self_hosted(runs_on: Any) -> bool:
    """A job is self-hosted if it asks for the ``self-hosted`` label or a runner group.

    Runner groups (``runs-on: {group: ...}``) only contain self-hosted or larger
    runners, so they carry the same exposure as an explicit self-hosted label.
    """
    return any("self-hosted" in label or label.startswith("group:") for label in runner_labels(runs_on))
