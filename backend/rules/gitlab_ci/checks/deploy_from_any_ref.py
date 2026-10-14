"""Production deploy jobs that are not limited to the default branch, tags or protected refs.

Any branch, and possibly merge request code, can then reach the production
deployment and its credentials. A protected environment in the project
settings also limits this, but actsense cannot see those settings.
"""
from rules.gitlab_ci.helpers.pipeline import deploys, environment, is_production, iter_jobs, restricted_to_trusted_refs, runs_in_merge_requests
from rules.registry import Rule

RULE = Rule(
    id="deploy_from_any_ref",
    severity="high",
    category="Deployments",
    locate=["environment"],
)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        if not (deploys(job) and is_production(job)):
            continue
        in_mrs = runs_in_merge_requests(job)
        if in_mrs or not restricted_to_trusted_refs(job):
            env = environment(job)["name"]
            issues.append(RULE.issue(
                f"Job '{job_name}' deploys to '{env}'" + (" and runs in merge request pipelines." if in_mrs else " from any branch: its rules do not limit it to the default branch, tags or protected refs."),
                job=job_name,
                evidence={"job": job_name, "environment": env, "merge_request_pipelines": in_mrs},
                recommendation="Add rules that only allow the default branch or tags (if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH, then when: never), mark the environment protected, and require deployment approval.",
            ))
    return issues
