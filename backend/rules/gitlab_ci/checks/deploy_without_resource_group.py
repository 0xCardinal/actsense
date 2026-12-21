"""Deploy jobs without a ``resource_group``.

Two pipelines can deploy to the same environment at once, or an older pipeline
can finish after a newer one and roll production back.
"""
import re

from rules.gitlab_ci.helpers.pipeline import deploys, environment, iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="deploy_without_resource_group",
    severity="medium",
    category="Deployments",
    locate=["environment"],
)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        env = environment(job).get("name", "")
        if deploys(job) and "$" not in env and not job.get("resource_group") and not re.match(r"review", env, re.IGNORECASE):
            issues.append(RULE.issue(
                f"Job '{job_name}' deploys to '{env}' without a resource_group, so deployments can overlap or run out of order.",
                job=job_name,
                evidence={"job": job_name, "environment": env},
                recommendation="Add resource_group: <environment> to serialise deployments, and turn on 'Prevent outdated deployment jobs' in the project's CI/CD settings.",
            ))
    return issues
