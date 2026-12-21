"""Deploy jobs that download every earlier job's artifacts.

Without ``needs`` or ``dependencies`` a job fetches the artifacts of all jobs in
earlier stages, so any of them can put files into the deployment.
"""
from rules.gitlab_ci.helpers.pipeline import deploys, iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="deploy_job_downloads_all_artifacts",
    severity="medium",
    category="Artifacts & Cache",
    locate=["environment"],
)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        if deploys(job) and "needs" not in job and "dependencies" not in job:
            issues.append(RULE.issue(
                f"Job '{job_name}' deploys with the artifacts of every earlier job, because it sets neither needs nor dependencies.",
                job=job_name,
                evidence={"job": job_name},
                recommendation="Name the jobs whose artifacts the deployment uses with needs: (or dependencies:), and dependencies: [] when it needs none.",
            ))
    return issues
