"""Write-scoped tokens on jobs that look read-only (test, lint, scan...).

Uses each job's *effective* permissions: job-level ``permissions`` replace
the workflow-level block, so a read-only job in a workflow that grants write
elsewhere is not reported.
"""
from rules.github_actions.helpers.permissions import effective_permissions, permissions_include_write
from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="excessive_write_permissions",
    severity="medium",
    category="Permissions & Access Control",
    locate=["permissions"],
)

READ_ONLY_OPERATIONS = ('test', 'lint', 'check', 'validate', 'scan', 'audit', 'analyze', 'verify')
WRITE_OPERATIONS = ('deploy', 'release', 'publish', 'push', 'tag', 'merge', 'commit', 'label', 'comment', 'update', 'bump', 'sync')


@RULE.check
def check(workflow):
    issues = []
    for job_name, job in iter_jobs(workflow):
        name_lower = f"{job_name} {job.get('name', '')}".lower()
        if not any(op in name_lower for op in READ_ONLY_OPERATIONS):
            continue
        if any(op in name_lower for op in WRITE_OPERATIONS):
            continue
        permissions = effective_permissions(workflow, job)
        if not permissions_include_write(permissions):
            continue
        scope = "job" if "permissions" in job else "workflow"
        issues.append(RULE.issue(
            f"Job '{job_name}' appears to be read-only but its GITHUB_TOKEN has write permissions (set at the {scope} level). Grant write only to jobs that need it.",
            job=job_name,
            evidence={"job": job_name, "permissions": permissions, "scope": scope},
        ))
    return issues
