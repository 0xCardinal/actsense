"""Pinned actions from publishers outside the trusted list.

High when the reference also looks suspicious (odd naming, throwaway owner
names); actions referenced by a branch are reported by
untrusted_action_unpinned instead.
"""
from rules.github_actions.helpers.actions import action_display_name, is_branch_ref, third_party_steps
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="untrusted_action_source",
    severity="medium",
    severities=("high",),
    category="Supply Chain Security",
)


def _suspicious_reasons(action_ref: str, owner: str):
    reasons = []
    action_name = action_ref.split("@")[0]
    if ".." in action_name or "--" in action_name:
        reasons.append("unusual naming pattern")
    if len(owner) < 3 or owner.lower() in ["test", "demo", "example", "temp", "tmp"]:
        reasons.append("suspicious owner name")
    return reasons


@RULE.check
def check(workflow):
    issues = []
    for action_ref, owner, job_name, step_name in third_party_steps(workflow):
        if is_branch_ref(action_ref.split("@")[-1]):
            continue
        reasons = _suspicious_reasons(action_ref, owner)
        description = (f"Action is from an untrusted publisher and {', '.join(reasons)}" if reasons
                       else "Action is from an untrusted or unknown publisher")
        issues.append(RULE.issue(
            f"Job '{job_name}' uses action '{action_ref}' from untrusted publisher. {description}.",
            severity="high" if reasons else "medium",
            job=job_name, step=step_name, action=action_ref, owner=owner,
            evidence={"action": action_ref, "owner": owner, "suspicious_patterns": reasons},
        ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_line_number(content, action_display_name(issue["action"]))
