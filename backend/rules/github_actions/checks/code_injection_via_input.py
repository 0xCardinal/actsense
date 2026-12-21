"""Workflow or composite-action inputs interpolated directly into shell commands.

Only people with write access can dispatch a workflow, so this is high rather
than critical, but it still lets a less-trusted maintainer (or a stolen PAT
with only actions:write) run arbitrary code with the workflow's secrets. In a
composite action, any caller passing untrusted text gets command injection.
"""
import re

from rules.github_actions.helpers.actions import composite_issues, composite_workflow
from rules.github_actions.helpers.workflow import event_inputs, input_used_in_run_command
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="code_injection_via_input",
    severity="high",
    severities=("medium",),
    category="Workflow Security",
)

INPUT_EXPRESSION = re.compile(r'\$\{\{[^}]*\binputs\.([A-Za-z0-9_-]+)[^}]*\}\}')


@RULE.check
def check(workflow):
    issues = []
    for input_name, input_def in event_inputs(workflow, "workflow_dispatch").items():
        input_type = input_def.get("type", "string") if isinstance(input_def, dict) else "string"
        if input_type == "string" and input_used_in_run_command(workflow, input_name):
            issues.append(RULE.issue(
                f"Workflow_dispatch input '{input_name}' is interpolated directly into a shell command. A crafted value executes as code; pass it through env: instead.",
                input=input_name,
                evidence={"input": input_name},
            ))
    return issues


@RULE.action_check
def check_composite(action_yml, action_ref):
    workflow = composite_workflow(action_yml)
    if workflow is None:
        return []
    issues = []
    for step in workflow["jobs"]["composite"]["steps"]:
        run = step.get("run")
        names = sorted(set(INPUT_EXPRESSION.findall(run))) if isinstance(run, str) else []
        if names:
            step_name = step.get("name", "unnamed")
            issues.append(RULE.issue(
                f"Composite action interpolates input(s) {', '.join(names)} directly into a shell command (step: '{step_name}'). Any caller passing untrusted text (a PR title, branch name, comment) gets command injection. Map inputs to env: and quote the variables.",
                severity="medium",
                step=step_name,
                evidence={"inputs": names, "step": step_name},
            ))
    return composite_issues(action_ref, issues)


@RULE.line_finder
def find_line(issue, content):
    return find_line_number(content, f"inputs.{issue['input']}") if issue.get("input") else None
