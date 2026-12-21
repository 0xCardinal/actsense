"""``CI_DEBUG_TRACE`` or ``CI_DEBUG_SERVICES`` turned on in the configuration.

Debug tracing prints every command with its expanded variables, including
masked secrets, into the job log.
"""
from rules.gitlab_ci.helpers.pipeline import iter_variable_blocks
from rules.registry import Rule

RULE = Rule(
    id="debug_trace_enabled",
    severity="critical",
    category="Secrets & Identity",
    locate=["CI_DEBUG_TRACE", "CI_DEBUG_SERVICES"],
)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, variables in iter_variable_blocks(pipeline):
        for name in ("CI_DEBUG_TRACE", "CI_DEBUG_SERVICES"):
            if variables.get(name, "").strip().lower() in ("true", "1", "yes"):
                issues.append(RULE.issue(
                    f"{'Job ' + repr(job_name) if job_name else 'The pipeline'} sets {name}, which writes every variable, secrets included, to the job log.",
                    job=job_name,
                    evidence={"job": job_name, "variable": name},
                    recommendation="Remove the variable from the configuration. Enable debug tracing only for a single manual run when troubleshooting, then delete that job log and rotate the secrets it exposed.",
                ))
    return issues
