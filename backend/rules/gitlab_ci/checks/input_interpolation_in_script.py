"""CI/CD inputs interpolated into job scripts with ``$[[ inputs.* ]]``.

Inputs are substituted into the configuration text before the job runs, so a
value containing quotes, ``;`` or ``$( )`` becomes part of the shell command.
"""
import re

from rules.gitlab_ci.helpers.pipeline import iter_jobs, job_script
from rules.registry import Rule

RULE = Rule(
    id="input_interpolation_in_script",
    severity="high",
    category="Workflow & Triggers",
    locate=["$[[ inputs.", "script"],
)

INPUT_INTERPOLATION = re.compile(r'\$\[\[\s*inputs\.([A-Za-z0-9_-]+)')


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        inputs = sorted({name for line in job_script(job) for name in INPUT_INTERPOLATION.findall(line)})
        if inputs:
            issues.append(RULE.issue(
                f"Job '{job_name}' interpolates input(s) {', '.join(inputs)} directly into its script. A value with shell syntax runs as part of the command.",
                job=job_name,
                evidence={"job": job_name, "inputs": inputs},
                recommendation="Pass the input through a job variable (variables: {TARGET: $[[ inputs.target ]]}) and quote \"$TARGET\" in the script, or restrict the input with options: or regex:.",
            ))
    return issues
