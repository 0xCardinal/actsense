"""Workflow-level write access to repository contents or to GitHub Actions.

``contents: write`` (or ``write-all``) lets a compromised workflow push code;
``actions: write`` lets it change workflow runs and caches.
"""
from rules.registry import Rule

RULE = Rule(
    id="overly_permissive",
    severity="high",
    category="Permissions & Access Control",
    locate=["permissions"],
)

CONTENTS_MESSAGE = "Workflow has write permissions to repository contents. This increases the attack surface if the workflow is compromised."
ACTIONS_MESSAGE = "Workflow has write permissions to GitHub Actions. This allows the workflow to modify or create actions, which is extremely dangerous."


@RULE.check
def check(workflow):
    permissions = workflow.get("permissions", {})
    messages = []
    if permissions == "write-all":
        messages.append(CONTENTS_MESSAGE)
    elif isinstance(permissions, dict):
        if permissions.get("contents") == "write":
            messages.append(CONTENTS_MESSAGE)
        if permissions.get("actions") == "write":
            messages.append(ACTIONS_MESSAGE)
    return [RULE.issue(message, permissions=permissions, evidence={"permissions": permissions}) for message in messages]
