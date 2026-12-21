"""Untrusted text moved into env: and then executed as code.

Passing ``${{ github.event.* }}`` through ``env:`` is the documented fix for
script injection, because ``"$TITLE"`` is expanded as data. It stops being a
fix when the script hands the variable to something that parses it again:
``eval``, ``bash -c "$TITLE"``, ``Invoke-Expression $env:TITLE``,
``python -c``. The attacker's text is then code once more.
"""
import re

from rules.github_actions.helpers.actions import check_composite_steps
from rules.github_actions.helpers.injection import references_any, tainted_run_steps, without_single_quoted
from rules.github_actions.helpers.triggers import privileged_untrusted_events
from rules.common.lines import find_line_in_job
from rules.registry import Rule

RULE = Rule(
    id="env_indirection_injection",
    severity="high",
    severities=("critical",),
    category="Workflow Security",
)

# Commands that parse their argument as code.
EVAL_SINK_RE = re.compile(
    r'(?:^|[\s;&|(`])(eval|(?:ba|z|k|da)?sh\s+-c|pwsh\s+-c(?:ommand)?|powershell\s+-c(?:ommand)?|Invoke-Expression|iex|'
    r'python3?\s+-c|node\s+-e|perl\s+-e|ruby\s+-e|php\s+-r|source\s+<\(|\.\s+<\()(?=[\s"\'$(]|$)',
    re.IGNORECASE,
)


def eval_sinks(workflow):
    """Yield (job_name, step, sink, variables, contexts) for each step that executes a tainted variable."""
    for job_name, _job, step, run, tainted in tainted_run_steps(workflow):
        if not tainted:
            continue
        for line in run.splitlines():
            match = EVAL_SINK_RE.search(line)
            if not match:
                continue
            # Inside single quotes the outer shell does not expand the variable,
            # so the inner command sees it as data again.
            expanded = without_single_quoted(line[match.end():])
            variables = references_any(expanded, tainted)
            if variables:
                contexts = sorted({c for v in variables for c in tainted[v]})
                yield job_name, step, " ".join(match.group(1).split()), variables, contexts
                break


@RULE.check
def check(workflow):
    issues = []
    privileged = sorted(privileged_untrusted_events(workflow))
    for job_name, step, sink, variables, contexts in eval_sinks(workflow):
        step_name = step.get("name", "unnamed")
        issues.append(RULE.issue(
            f"Job '{job_name}' passes {', '.join('$' + v for v in variables)} (from {', '.join(contexts)}) to {sink} "
            f"(step: '{step_name}'). Moving the value into env: does not help when it is parsed as code again.",
            severity="critical" if privileged else "high",
            job=job_name,
            step=step_name,
            sink=sink,
            evidence={"job": job_name, "step": step_name, "sink": sink, "variables": variables,
                      "untrusted_contexts": contexts, "privileged_triggers": privileged},
            recommendation="Use the variable only as quoted data (\"$VAR\"); do not eval it, build a command string from it, "
                           "or pass it to bash -c / Invoke-Expression. Validate it against an allow-list if it must select a command.",
        ))
    return issues


@RULE.action_check
def check_composite(action_yml, action_ref):
    return check_composite_steps(check, action_yml, action_ref)


@RULE.line_finder
def find_line(issue, content):
    sink = issue.get("sink", "")
    return find_line_in_job(content, issue.get("job"), sink, "run:")
