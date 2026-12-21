"""``continue-on-error`` on jobs or steps that should fail the run.

A failing build, test or security scan that is allowed to continue is
silently ignored.
"""
from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="continue_on_error_critical_job",
    severity="medium",
    category="Best Practices",
    locate=["continue-on-error"],
)

CRITICAL_PATTERNS = (
    'deploy', 'release', 'publish', 'build', 'test', 'security', 'audit',
    'lint', 'check', 'verify', 'validate', 'sign', 'push', 'production',
)


def _is_critical(name) -> bool:
    return any(pattern in str(name).lower() for pattern in CRITICAL_PATTERNS)


@RULE.check
def check(workflow):
    issues = []
    for job_name, job in iter_jobs(workflow):
        if not _is_critical(job_name):
            continue
        if job.get("continue-on-error", False):
            issues.append(RULE.issue(
                f"Job '{job_name}' is a critical job but has continue-on-error enabled. Failures may be silently ignored.",
                job=job_name,
                evidence={"job": job_name, "continue_on_error": True},
            ))
        for step in job.get("steps", []) or []:
            if not isinstance(step, dict) or not step.get("continue-on-error", False):
                continue
            step_name = step.get("name", "unnamed")
            if _is_critical(step_name):
                issues.append(RULE.issue(
                    f"Critical step '{step_name}' in job '{job_name}' has continue-on-error enabled. Failures may be silently ignored.",
                    job=job_name,
                    step=step_name,
                    evidence={"job": job_name, "step": step_name, "continue_on_error": True},
                ))
    return issues
