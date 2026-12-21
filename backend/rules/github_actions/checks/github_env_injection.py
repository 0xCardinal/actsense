"""Untrusted input written to $GITHUB_ENV or $GITHUB_PATH.

An attacker can define variables such as ``LD_PRELOAD``/``NODE_OPTIONS`` or
prepend a directory to ``PATH``, achieving code execution in later (trusted)
steps.
"""
from rules.github_actions.helpers.actions import check_composite_steps
from rules.github_actions.helpers.injection import env_file_writes
from rules.common.lines import find_line_in_job, find_line_number
from rules.registry import Rule

RULE = Rule(
    id="github_env_injection",
    severity="critical",
    category="Workflow Security",
)


@RULE.check
def check(workflow):
    issues = []
    for job_name, step, sink in env_file_writes(workflow):
        if sink != "GITHUB_ENV/GITHUB_PATH":
            continue
        step_name = step.get("name", "unnamed")
        issues.append(RULE.issue(
            f"Job '{job_name}' writes user-controllable input to $GITHUB_ENV/$GITHUB_PATH (step: '{step_name}'). An attacker can inject variables like LD_PRELOAD or alter PATH to execute code in later steps.",
            job=job_name, step=step_name,
            evidence={"job": job_name, "step": step_name, "sink": sink},
            recommendation="Never write ${{ github.event.* }} (or other user-controllable context) to $GITHUB_ENV or $GITHUB_PATH. Pass the value via an intermediate env var and validate it first.",
        ))
    return issues


@RULE.action_check
def check_composite(action_yml, action_ref):
    return check_composite_steps(check, action_yml, action_ref)


@RULE.line_finder
def find_line(issue, content):
    return (find_line_in_job(content, issue.get("job"), "GITHUB_ENV", "GITHUB_PATH")
            or find_line_number(content, "GITHUB_ENV", issue.get("job")))
