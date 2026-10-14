"""Actions pinned to an abbreviated commit SHA.

A short SHA can become ambiguous as a repository grows; the full 40-character
SHA is the only immutable reference.
"""
import re

from rules.github_actions.helpers.actions import action_display_name, collect_action_refs
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="short_hash_pinning",
    severity="low",
    category="Action Pinning & Immutability",
)


@RULE.check
def check(workflow):
    issues = []
    for action_ref in collect_action_refs(workflow):
        action_name, ref = action_ref.rsplit("@", 1)
        if 7 <= len(ref) < 40 and re.match(r'^[a-f0-9]+$', ref):
            issues.append(RULE.issue(
                f"Action '{action_ref}' uses short SHA '{ref}' ({len(ref)} characters) instead of the full 40-character commit SHA. While functional, full SHA provides better security.",
                action=action_ref,
                sha=ref,
                evidence={
                    "action_reference": action_ref,
                    "action_name": action_name,
                    "reference_type": "short_sha",
                    "reference_value": ref,
                    "sha_length": len(ref),
                    "current_pinning": f"Short SHA: {ref} ({len(ref)} chars)",
                },
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_line_number(content, action_display_name(issue["action"]))
