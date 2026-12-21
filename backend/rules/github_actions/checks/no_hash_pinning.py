"""Actions pinned to a version tag instead of a commit SHA.

Tags can be moved or overwritten, so a tag does not guarantee the code that
runs is the code that was reviewed.
"""
import re

from rules.github_actions.helpers.actions import action_display_name, collect_action_refs
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="no_hash_pinning",
    severity="medium",
    category="Action Pinning & Immutability",
)


@RULE.check
def check(workflow):
    issues = []
    for action_ref in collect_action_refs(workflow):
        action_name, ref = action_ref.rsplit("@", 1)
        is_sha = len(ref) >= 7 and re.match(r'^[a-f0-9]+$', ref)
        is_tag = ref.startswith("v") or re.match(r'^\d+\.\d+', ref)
        if is_tag and not is_sha:
            issues.append(RULE.issue(
                f"Action '{action_ref}' uses version tag '{ref}' instead of an immutable commit SHA hash. Tags can be moved or overwritten, creating a security risk.",
                action=action_ref,
                tag=ref,
                evidence={
                    "action_reference": action_ref,
                    "action_name": action_name,
                    "reference_type": "version_tag",
                    "reference_value": ref,
                    "current_pinning": f"Tag: {ref}",
                },
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_line_number(content, action_display_name(issue["action"]))
