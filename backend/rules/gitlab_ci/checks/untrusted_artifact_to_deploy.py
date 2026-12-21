"""Deploy jobs that consume artifacts from jobs that run in merge request pipelines.

The producing job runs the merge request's code, so its author decides what
the artifact contains; deploying it gives that code production access.
"""
from rules.gitlab_ci.helpers.pipeline import deploys, iter_jobs, restricted_to_trusted_refs, runs_in_merge_requests
from rules.registry import Rule

RULE = Rule(
    id="untrusted_artifact_to_deploy",
    severity="high",
    category="Artifacts & Cache",
    locate=["needs", "dependencies"],
)


def _producers(job):
    names = []
    for key in ("needs", "dependencies"):
        for entry in job.get(key) or [] if isinstance(job.get(key), list) else []:
            if isinstance(entry, str):
                names.append(entry)
            elif isinstance(entry, dict) and isinstance(entry.get("job"), str) and entry.get("artifacts", True) is not False and not entry.get("project") and not entry.get("pipeline"):
                names.append(entry["job"])
    return names


@RULE.pipeline_check
def check(pipeline):
    jobs = dict(iter_jobs(pipeline))
    issues = []
    for job_name, job in jobs.items():
        if not deploys(job):
            continue
        untrusted = [name for name in _producers(job)
                     if name in jobs and runs_in_merge_requests(jobs[name]) and not restricted_to_trusted_refs(jobs[name])]
        if untrusted:
            issues.append(RULE.issue(
                f"Job '{job_name}' deploys artifacts from {', '.join(untrusted)}, which also run in merge request pipelines.",
                job=job_name,
                evidence={"job": job_name, "producers": untrusted},
                recommendation="Build the deployed artifact in a job that runs only on the default branch or tags, or rebuild it in the deploy pipeline. Verify a checksum or signature before deploying.",
            ))
    return issues
