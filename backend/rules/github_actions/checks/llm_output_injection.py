"""Model output used as code.

What a model answers is controlled by whatever text it read, so an LLM step's
output is as untrusted as the issue or pull request behind it. Interpolating
``${{ steps.<llm>.outputs.* }}`` into a ``run:`` script, or writing it to
``$GITHUB_ENV``, executes what the model was told to say.
"""
import re

from rules.github_actions.helpers.ai import is_llm_step
from rules.github_actions.helpers.triggers import untrusted_events
from rules.github_actions.helpers.workflow import iter_jobs
from rules.common.lines import find_line_in_job
from rules.registry import Rule

RULE = Rule(
    id="llm_output_injection",
    severity="high",
    severities=("critical",),
    category="AI & Agentic Workflows",
)

_STEP_OUTPUT_RE = re.compile(r'\$\{\{[^}]*\bsteps\.([A-Za-z0-9_-]+)\.outputs\.[A-Za-z0-9_-]+[^}]*\}\}')


@RULE.check
def check(workflow):
    issues = []
    events = sorted(untrusted_events(workflow))
    for job_name, job in iter_jobs(workflow):
        llm_ids = {}
        for step in job.get("steps", []) or []:
            if not isinstance(step, dict):
                continue
            run = step.get("run")
            if isinstance(run, str):
                used = sorted({m for m in _STEP_OUTPUT_RE.findall(run) if m in llm_ids})
                if used:
                    step_name = step.get("name", "unnamed")
                    sources = [llm_ids[u] for u in used]
                    issues.append(RULE.issue(
                        f"Job '{job_name}' interpolates the output of {', '.join(sources)} into a shell script (step: '{step_name}'). "
                        "Text the model read can steer its answer into commands that run on the runner.",
                        severity="critical" if events else "high",
                        job=job_name,
                        step=step_name,
                        evidence={"job": job_name, "step": step_name, "llm_steps": used, "llm_actions": sources,
                                  "triggers": events},
                        recommendation="Pass model output through env: and treat it as data (quote it, validate it against an "
                                       "expected format); never eval it or build commands from it.",
                    ))
            if is_llm_step(step) and isinstance(step.get("id"), str):
                llm_ids[step["id"]] = step.get("uses") or "agent CLI"
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_line_in_job(content, issue.get("job"),
                            *[f"steps.{step_id}.outputs" for step_id in issue["evidence"].get("llm_steps", [])])
