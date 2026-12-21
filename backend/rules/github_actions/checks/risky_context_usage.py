"""User-controllable GitHub context used in run, env or with values.

Severity follows where the value lands:
  * ``run:`` - the expression is substituted into the script *before* the
    shell parses it: direct command injection (critical).
  * ``env:`` - the recommended mitigation. Reported as low so the value is
    still reviewed (it must be quoted, and not eval'd, where it is used).
  * ``with:`` - handed to an action as data; low, informational.
``actions/github-script``'s ``script`` input is reported by script_injection
instead, and a run step that writes the value to $GITHUB_ENV/$GITHUB_PATH/
$GITHUB_OUTPUT is reported by github_env_injection / github_output_injection.
"""
from typing import List

from rules.github_actions.helpers.actions import check_composite_steps
from rules.github_actions.helpers.injection import env_file_writes, risky_contexts_in
from rules.github_actions.helpers.workflow import iter_steps
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="risky_context_usage",
    severity="critical",
    severities=("low",),
    category="Workflow Security",
)


def _contexts_in_values(values) -> List[str]:
    found: List[str] = []
    for value in values:
        for ctx in risky_contexts_in(value):
            if ctx not in found:
                found.append(ctx)
    return found


def _preview(ctxs: List[str]) -> str:
    return ", ".join(ctxs[:3]) + ("..." if len(ctxs) > 3 else "")


def find_risky_context_usage(workflow):
    issues = []
    for job_name, step in iter_steps(workflow):
        step_name = step.get("name", "unnamed")
        in_run = risky_contexts_in(step.get("run", ""))
        env = step.get("env", {})
        in_env = _contexts_in_values(env.values()) if isinstance(env, dict) else []
        with_params = step.get("with", {})
        is_github_script = "actions/github-script@" in str(step.get("uses", ""))
        in_with = _contexts_in_values(
            value for key, value in with_params.items() if not (is_github_script and key == "script")
        ) if isinstance(with_params, dict) else []

        if in_run:
            issues.append(RULE.issue(
                f"Job '{job_name}' interpolates user-controllable context directly into a shell command (step: '{step_name}'): {_preview(in_run)}. The value is substituted into the script before the shell runs it, so crafted input executes as code. Pass it through env: and reference the variable instead.",
                job=job_name, step=step_name,
                evidence={"job": job_name, "step": step_name, "risky_contexts": list(dict.fromkeys(in_run + in_env + in_with)), "usage_location": "run_command"},
                recommendation="Move risky context variables to environment variables and add input validation. Never use ${{ github.event.* }} directly in shell commands.",
            ))
        elif in_env:
            issues.append(RULE.issue(
                f"Job '{job_name}' passes user-controllable context through environment variables (step: '{step_name}'): {_preview(in_env)}. This is the safe pattern; make sure the variable is always double-quoted and never passed to eval or a nested shell.",
                severity="low", job=job_name, step=step_name,
                evidence={"job": job_name, "step": step_name, "risky_contexts": in_env, "usage_location": "environment_variable"},
                recommendation="Quote the variable (\"$VAR\") wherever it is used and validate it against an allowlist if it drives control flow.",
            ))
        elif in_with:
            issues.append(RULE.issue(
                f"Job '{job_name}' passes user-controllable context to an action input (step: '{step_name}'): {_preview(in_with)}. Confirm the action treats this input as data and does not execute it.",
                severity="low", job=job_name, step=step_name,
                evidence={"job": job_name, "step": step_name, "risky_contexts": in_with, "usage_location": "action_parameter"},
                recommendation="Validate risky context variables before passing to actions. Use allowlists and sanitize input.",
            ))
    return issues


@RULE.check
def check(workflow):
    # A run step that writes the value to a runner environment file is reported
    # by the more specific env-file injection rules, so the same line is not
    # reported twice. Only the run_command variant is dropped.
    env_file_steps = {(job_name, step.get("name", "unnamed"))
                      for job_name, step, sink in env_file_writes(workflow) if sink != "GITHUB_STEP_SUMMARY"}
    return [
        issue for issue in find_risky_context_usage(workflow)
        if not (issue["evidence"]["usage_location"] == "run_command" and (issue["job"], issue["step"]) in env_file_steps)
    ]


@RULE.action_check
def check_composite(action_yml, action_ref):
    return check_composite_steps(find_risky_context_usage, action_yml, action_ref)


@RULE.line_finder
def find_line(issue, content):
    job = issue.get("job", "")
    for ctx in issue.get("evidence", {}).get("risky_contexts", []):
        name = ctx.split(" (")[0] if " (" in ctx else ctx
        for term in (name, name.replace("github.event.", ""), name.split(".")[-1] if "." in name else name):
            line = find_line_number(content, term, job)
            if line:
                return line
    # Fall back to the first ${{ near the step, then anywhere in the job.
    step_name = issue.get("step", "")
    if step_name and step_name != "unnamed":
        line = find_line_number(content, step_name, job)
        if line:
            lines = content.split('\n')
            for i in range(max(0, line - 3), min(len(lines), line + 5)):
                if "${{" in lines[i]:
                    return i + 1
            return line
    return find_line_number(content, "${{", job) or find_line_number(content, "run:", job)
