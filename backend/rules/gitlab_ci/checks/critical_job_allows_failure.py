"""Deploy, release and security-scanning jobs with ``allow_failure``.

A failing scan or deployment check then leaves the pipeline green, so
vulnerable code can merge or ship despite the control failing.
"""
from rules.gitlab_ci.helpers.pipeline import is_critical_job, iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="critical_job_allows_failure",
    severity="high",
    category="Workflow & Triggers",
    locate=["allow_failure"],
)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        allow = job.get("allow_failure")
        if (allow is True or isinstance(allow, dict)) and is_critical_job(job_name, job):
            issues.append(RULE.issue(
                f"Job '{job_name}' is a deploy, release or security job but has allow_failure set, so its failure does not fail the pipeline.",
                job=job_name,
                evidence={"job": job_name, "allow_failure": allow},
                recommendation="Remove allow_failure (it defaults to false) so the control blocks the pipeline. Enforce mandatory scanners with a pipeline execution policy.",
            ))
    return issues
