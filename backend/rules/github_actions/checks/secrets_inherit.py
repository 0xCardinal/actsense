"""Reusable workflow calls that inherit all secrets.

``secrets: inherit`` forwards every secret available to the caller to the
called workflow, with no per-secret control.
"""
from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="secrets_inherit",
    severity="medium",
    category="Secrets & Credentials",
    locate=["secrets:"],
)


@RULE.check
def check(workflow):
    issues = []
    for job_name, job in iter_jobs(workflow):
        uses = job.get("uses", "")
        secrets = job.get("secrets")
        if isinstance(secrets, str) and secrets.strip().lower() == "inherit":
            issues.append(RULE.issue(
                f"Job '{job_name}' calls reusable workflow '{uses}' with 'secrets: inherit', forwarding all of the caller's secrets without restriction.",
                job=job_name,
                action=uses,
                evidence={"job": job_name, "workflow": uses},
                recommendation="Pass only the secrets the reusable workflow requires, explicitly by name, instead of 'secrets: inherit'.",
            ))
    return issues
