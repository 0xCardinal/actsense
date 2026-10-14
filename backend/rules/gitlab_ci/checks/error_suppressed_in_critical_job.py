"""Deploy, release and security jobs that ignore command failures.

``|| true``, ``|| exit 0`` and ``set +e`` turn a failed check or deployment
step into success, so the pipeline reports a control that never ran.
"""
import re

from rules.gitlab_ci.helpers.pipeline import is_critical_job, iter_jobs, job_script
from rules.registry import Rule

RULE = Rule(
    id="error_suppressed_in_critical_job",
    severity="medium",
    category="Workflow & Triggers",
    locate=["|| true", "|| exit 0", "set +e"],
)

SUPPRESSION = re.compile(r'\|\|\s*(true|:|exit\s+0)\s*$|^\s*set\s+\+e\b', re.MULTILINE)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        if not is_critical_job(job_name, job):
            continue
        suppressed = [line.strip() for line in job_script(job) if SUPPRESSION.search(line)]
        if suppressed:
            issues.append(RULE.issue(
                f"Job '{job_name}' ignores the failure of {len(suppressed)} command(s) in a deploy, release or security job.",
                job=job_name,
                evidence={"job": job_name, "commands": [c[:200] for c in suppressed]},
                recommendation="Let the commands fail the job. Handle expected exit codes explicitly (allow_failure:exit_codes for the job, or a checked condition) rather than discarding every failure.",
            ))
    return issues
