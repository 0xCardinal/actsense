"""Write scopes granted to the GITHUB_TOKEN.

High at workflow level, where every job inherits them; medium on a single job.
``write-all`` is reported by github_token_write_all instead.
"""
from rules.github_actions.helpers.workflow import iter_jobs
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="github_token_write_permissions",
    severity="high",
    severities=("medium",),
    category="Permissions & Access Control",
)


def _write_scopes(permissions):
    return [k for k, v in permissions.items() if v == "write"] if isinstance(permissions, dict) else []


@RULE.check
def check(workflow):
    issues = []
    permissions = workflow.get("permissions", {})
    write_scopes = _write_scopes(permissions)
    if write_scopes:
        issues.append(RULE.issue(
            f"GITHUB_TOKEN has write permissions: {', '.join(write_scopes)}. Review if these are necessary.",
            permissions=permissions,
            evidence={"permissions": permissions, "write_permissions": write_scopes},
        ))
    for job_name, job in iter_jobs(workflow):
        job_permissions = job.get("permissions", {})
        write_scopes = _write_scopes(job_permissions)
        if write_scopes:
            issues.append(RULE.issue(
                f"Job '{job_name}' GITHUB_TOKEN has write permissions: {', '.join(write_scopes)}",
                severity="medium",
                job=job_name,
                permissions=job_permissions,
                evidence={"job": job_name, "permissions": job_permissions, "write_permissions": write_scopes},
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_line_number(content, "permissions", issue.get("message", ""))
