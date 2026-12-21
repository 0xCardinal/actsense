"""Untrusted text printed to the log, where the runner reads workflow commands.

The runner scans every line a step prints for ``::command::`` syntax.
``set-env`` and ``add-path`` are disabled, but ``::set-output``,
``::save-state``, ``::add-mask::``, ``::stop-commands::`` and ``::echo::``
still work. Printing an attacker's text lets them set this step's outputs,
hide later log lines (including the evidence of their own payload) or turn
command processing off for the rest of the step.
"""
import re

from rules.github_actions.helpers.actions import check_composite_steps
from rules.github_actions.helpers.injection import references_any, tainted_run_steps, without_single_quoted
from rules.github_actions.helpers.workflow import iter_jobs
from rules.common.lines import find_line_in_job, job_line_range
from rules.registry import Rule

RULE = Rule(
    id="workflow_command_injection",
    severity="medium",
    severities=("high",),
    category="Workflow Security",
)

_PRINT_RE = re.compile(r'^\s*(echo|printf|Write-Host|Write-Output)\b', re.IGNORECASE)
_STEP_OUTPUT_RE = re.compile(r'\bsteps\.([A-Za-z0-9_-]+)\.outputs\.')


def _consumed_step_ids(workflow):
    ids = set()

    def walk(value):
        if isinstance(value, str):
            ids.update(_STEP_OUTPUT_RE.findall(value))
        elif isinstance(value, dict):
            for v in value.values():
                walk(v)
        elif isinstance(value, list):
            for v in value:
                walk(v)

    for _, job in iter_jobs(workflow):
        walk(job)
    return ids


@RULE.check
def check(workflow):
    issues = []
    consumed = _consumed_step_ids(workflow)
    for job_name, _job, step, run, tainted in tainted_run_steps(workflow):
        if not tainted:
            continue
        for line in run.splitlines():
            if not _PRINT_RE.match(line) or ">" in line or "|" in line:
                continue  # redirected or piped output never reaches the log
            variables = references_any(without_single_quoted(line), tainted)
            if not variables:
                continue
            step_name = step.get("name", "unnamed")
            step_id = step.get("id") if isinstance(step.get("id"), str) else None
            outputs_used = step_id in consumed
            contexts = sorted({c for v in variables for c in tainted[v]})
            issues.append(RULE.issue(
                f"Job '{job_name}' prints {', '.join('$' + v for v in variables)} (from {', '.join(contexts)}) to the log "
                f"(step: '{step_name}'). The text can carry ::set-output, ::add-mask:: or ::stop-commands:: workflow commands"
                + (f", and step '{step_id}''s outputs are used later in the workflow." if outputs_used else "."),
                severity="high" if outputs_used else "medium",
                job=job_name,
                step=step_name,
                evidence={"job": job_name, "step": step_name, "variables": variables, "untrusted_contexts": contexts,
                          "step_id": step_id, "outputs_consumed": outputs_used},
                recommendation="Do not print untrusted text, or wrap it in a one-off ::stop-commands::<random token> block. "
                               "Write outputs with $GITHUB_OUTPUT and a random heredoc delimiter.",
            ))
            break
    return issues


@RULE.action_check
def check_composite(action_yml, action_ref):
    return check_composite_steps(check, action_yml, action_ref)


@RULE.line_finder
def find_line(issue, content):
    bounds = job_line_range(content, issue.get("job"))
    if bounds:
        lines = content.split("\n")
        for i in range(*bounds):
            if _PRINT_RE.match(lines[i]) and ">" not in lines[i] and references_any(lines[i], issue["evidence"].get("variables", [])):
                return i + 1
    return find_line_in_job(content, issue.get("job"), "run:")
