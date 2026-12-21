"""Untrusted input written to $GITHUB_OUTPUT.

Step outputs feed later steps and jobs, which may use them in commands or
decisions they treat as trusted.
"""
from rules.github_actions.helpers.actions import check_composite_steps
from rules.github_actions.helpers.injection import env_file_writes
from rules.common.lines import find_line_in_job, find_line_number
from rules.registry import Rule

RULE = Rule(
    id="github_output_injection",
    severity="high",
    category="Workflow Security",
)


@RULE.check
def check(workflow):
    issues = []
    for job_name, step, sink in env_file_writes(workflow):
        if sink != "GITHUB_OUTPUT":
            continue
        step_name = step.get("name", "unnamed")
        issues.append(RULE.issue(
            f"Job '{job_name}' writes user-controllable input to $GITHUB_OUTPUT (step: '{step_name}'). This can poison step outputs consumed by later steps or jobs.",
            job=job_name, step=step_name,
            evidence={"job": job_name, "step": step_name, "sink": sink},
            recommendation="Do not write user-controllable context directly to $GITHUB_OUTPUT. Sanitize and validate the value via an intermediate env var first.",
        ))
    return issues


@RULE.action_check
def check_composite(action_yml, action_ref):
    return check_composite_steps(check, action_yml, action_ref)


@RULE.line_finder
def find_line(issue, content):
    return (find_line_in_job(content, issue.get("job"), "GITHUB_OUTPUT")
            or find_line_number(content, "GITHUB_OUTPUT", issue.get("job")))
