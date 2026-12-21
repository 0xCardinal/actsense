"""Per-branch (dynamic) environments that are never stopped.

Review apps and other dynamic environments keep running, with their
credentials and exposed endpoints, long after the branch is gone.
"""
from rules.gitlab_ci.helpers.pipeline import deploys, environment, iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="dynamic_environment_without_stop",
    severity="medium",
    category="Deployments",
    locate=["environment"],
)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        env = environment(job)
        if deploys(job) and "$" in env.get("name", "") and not env.get("on_stop") and not env.get("auto_stop_in"):
            issues.append(RULE.issue(
                f"Job '{job_name}' creates dynamic environment '{env['name']}' with no on_stop job or auto_stop_in.",
                job=job_name,
                evidence={"job": job_name, "environment": env["name"]},
                recommendation="Add environment:on_stop pointing at a teardown job, and auto_stop_in: (for example 1 week) so abandoned environments are removed.",
            ))
    return issues
