"""Pull-request workflows that approve or merge pull requests themselves.

Auto-approval or auto-merge from a workflow undermines code review and the
branch protection rules that rely on it.
"""
import re

from rules.github_actions.helpers.workflow import iter_steps, on_events
from rules.registry import Rule

RULE = Rule(
    id="branch_protection_bypass",
    severity="high",
    category="Permissions & Access Control",
    locate=["gh pr"],
)

# Match specific sinks only: the `gh pr review/merge/approve` CLI commands or a
# direct call to the PR reviews API approving the PR. Bare words like
# "merge"/"approve"/"bypass" (e.g. `git merge main`) are not flagged.
GH_PR_APPROVE = re.compile(r'gh\s+pr\s+(review|merge|approve)\b', re.IGNORECASE)
REVIEWS_API = re.compile(r'pulls/[^/\s]+/reviews', re.IGNORECASE)


@RULE.check
def check(workflow):
    issues = []
    events = on_events(workflow)
    if "pull_request" not in events and "pull_request_target" not in events:
        return issues

    for job_name, step in iter_steps(workflow):
        run = step.get("run", "")
        uses = step.get("uses", "")
        if isinstance(run, str) and (GH_PR_APPROVE.search(run) or REVIEWS_API.search(run)):
            issues.append(RULE.issue(
                "Workflow may auto-approve/merge PRs, bypassing branch protection rules. This undermines code review and security controls.",
                job=job_name,
                step=step.get("name", "unnamed"),
                evidence={"job": job_name, "step": step.get("name", "unnamed")},
            ))
        if isinstance(uses, str) and ("auto-approve" in uses.lower() or "auto-merge" in uses.lower()):
            issues.append(RULE.issue(
                "Workflow uses action that may auto-approve/merge PRs. This bypasses branch protection rules and security controls.",
                job=job_name,
                action=uses,
                evidence={"job": job_name, "action": uses},
            ))
    return issues
