"""Jobs that use secrets inside a deployment environment (informational).

The environment's protection rules are what stand between a workflow run and
those secrets, so they need to be configured.
"""
from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="environment_with_secrets",
    severity="medium",
    category="Secrets & Credentials",
    locate=["environment:"],
)


@RULE.check
def check(workflow):
    issues = []
    for job_name, job in iter_jobs(workflow):
        environment = job.get("environment", "")
        if not isinstance(environment, dict):
            continue
        env_name = environment.get("name", "")
        if env_name and "secrets." in str(job):
            issues.append(RULE.issue(
                f"Job '{job_name}' uses environment '{env_name}' with secrets. Ensure environment protection rules are configured.",
                job=job_name,
                environment=env_name,
                evidence={"job": job_name, "environment": env_name},
            ))
    return issues
