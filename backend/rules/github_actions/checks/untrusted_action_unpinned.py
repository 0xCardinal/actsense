"""Actions from untrusted publishers referenced by a branch.

The publisher can change what runs at any time. Trusted publishers are
configured in ``backend/config.yaml``.
"""
from rules.github_actions.helpers.actions import action_display_name, is_branch_ref, third_party_steps
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="untrusted_action_unpinned",
    severity="high",
    category="Supply Chain Security",
)


@RULE.check
def check(workflow):
    issues = []
    for action_ref, owner, job_name, step_name in third_party_steps(workflow):
        ref = action_ref.split("@")[-1]
        if is_branch_ref(ref):
            issues.append(RULE.issue(
                f"Untrusted third-party action '{action_ref}' is not pinned to a specific version. This is extremely dangerous as the action can be updated with malicious code.",
                job=job_name, step=step_name, action=action_ref, owner=owner,
                evidence={"action": action_ref, "owner": owner, "reference": ref},
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_line_number(content, action_display_name(issue["action"]))
