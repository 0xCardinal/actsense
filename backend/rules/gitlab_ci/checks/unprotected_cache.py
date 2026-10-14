"""Caches shared between protected and unprotected branches.

``cache:unprotect: true`` lets jobs on any branch, including merge requests from
developers, write cache entries that protected-branch jobs then restore and run.
"""
from rules.gitlab_ci.helpers.pipeline import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="unprotected_cache",
    severity="high",
    category="Artifacts & Cache",
    locate=["unprotect"],
)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        caches = job.get("cache")
        caches = caches if isinstance(caches, list) else [caches]
        if any(isinstance(c, dict) and c.get("unprotect") is True for c in caches):
            issues.append(RULE.issue(
                f"Job '{job_name}' sets cache:unprotect, so unprotected branches can poison the cache protected branches use.",
                job=job_name,
                evidence={"job": job_name},
                recommendation="Remove unprotect: true so protected and unprotected refs keep separate caches. Do not restore tools or dependencies from a cache in release and deploy jobs; install them from pinned sources.",
            ))
    return issues
