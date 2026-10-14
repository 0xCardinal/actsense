"""Deploy jobs with no runner ``tags``.

An untagged job runs on any runner that accepts untagged jobs, including shared
runners that also execute other projects' code, rather than on a runner kept
for deployments.
"""
from rules.gitlab_ci.helpers.pipeline import deploys, environment, iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="deploy_job_without_runner_tags",
    severity="medium",
    category="Runners & Isolation",
    locate=["environment"],
)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        if deploys(job) and not job.get("tags"):
            env = environment(job)["name"]
            issues.append(RULE.issue(
                f"Job '{job_name}' deploys to '{env}' but sets no runner tags, so any runner that accepts untagged jobs can run it.",
                job=job_name,
                evidence={"job": job_name, "environment": env},
                recommendation="Give deployment runners a unique tag, mark them protected, turn off 'Run untagged jobs' on them, and add that tag to the deploy job.",
            ))
    return issues
