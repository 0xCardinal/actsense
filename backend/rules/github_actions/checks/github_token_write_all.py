"""``permissions: write-all`` for the GITHUB_TOKEN, at workflow or job level.

Grants every write scope, far more than any single workflow needs.
"""
from rules.github_actions.helpers.workflow import iter_jobs
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="github_token_write_all",
    severity="high",
    category="Permissions & Access Control",
)


@RULE.check
def check(workflow):
    issues = []
    if workflow.get("permissions", {}) == "write-all":
        issues.append(RULE.issue(
            "Workflow uses write-all permissions for GITHUB_TOKEN. This grants excessive access and significantly increases the attack surface.",
            permissions="write-all",
            evidence={"permissions": "write-all"},
        ))
    for job_name, job in iter_jobs(workflow):
        if job.get("permissions", {}) == "write-all":
            issues.append(RULE.issue(
                f"Job '{job_name}' uses write-all permissions for GITHUB_TOKEN",
                job=job_name,
                permissions="write-all",
                evidence={"job": job_name, "permissions": "write-all"},
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_line_number(content, "permissions", issue.get("message", ""))
