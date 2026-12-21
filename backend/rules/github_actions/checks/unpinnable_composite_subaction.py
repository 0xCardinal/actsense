"""Composite actions that call other actions by tag or branch.

Pinning the composite action to a SHA does not pin what it calls: a moved tag
in a sub-action changes the code that runs.
"""
import re

from rules.github_actions.helpers.actions import composite_workflow
from rules.registry import Rule

RULE = Rule(
    id="unpinnable_composite_subaction",
    severity="high",
    category="Action Pinning & Immutability",
)


@RULE.action_check
def check(action_yml, action_ref):
    workflow = composite_workflow(action_yml)
    issues = []
    for step in workflow["jobs"]["composite"]["steps"] if workflow else []:
        uses = step.get("uses", "")
        if not (isinstance(uses, str) and "/" in uses and "@" in uses):
            continue
        ref = uses.split("@")[-1]
        if not (len(ref) >= 7 and re.match(r'^[a-f0-9]+$', ref)):
            issues.append(RULE.issue(
                f"Composite action uses sub-action '{uses}' without full commit SHA pinning. Tags and branches are mutable and pose security risks.",
                action=action_ref,
                subaction=uses,
                evidence={"action": action_ref, "subaction": uses, "reference": ref},
            ))
    return issues
