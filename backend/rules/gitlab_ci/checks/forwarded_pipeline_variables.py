"""Downstream pipelines that receive the upstream pipeline's variables.

``trigger:forward:pipeline_variables: true`` passes every variable a user set
when running the pipeline (and those from triggers and schedules) to the
downstream project, which may have different owners and runners.
"""
from rules.gitlab_ci.helpers.pipeline import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="forwarded_pipeline_variables",
    severity="high",
    category="Workflow & Triggers",
    locate=["pipeline_variables", "trigger"],
)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        trigger = job.get("trigger")
        forward = trigger.get("forward") if isinstance(trigger, dict) else None
        if isinstance(forward, dict) and forward.get("pipeline_variables") is True:
            target = trigger.get("project") or trigger.get("include") or "child pipeline"
            issues.append(RULE.issue(
                f"Job '{job_name}' forwards all pipeline variables to its downstream pipeline ({target}).",
                job=job_name,
                evidence={"job": job_name, "downstream": target},
                recommendation="Remove pipeline_variables: true and pass only the values the downstream pipeline needs, through trigger:inputs or job variables.",
            ))
    return issues
