"""Read the common shapes of a workflow without crashing on malformed YAML."""
import re
from typing import Any, Dict


def on_events(workflow: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize the ``on:`` block to ``{event_name: config_dict}``.

    ``on`` may be a string (``on: push``), a list (``on: [push, pull_request]``)
    or a mapping whose values can be ``None`` (``workflow_call:`` with no body).
    Every trigger-aware check goes through this so none of them crash on, or
    silently ignore, the shorter forms.
    """
    on = workflow.get("on") if isinstance(workflow, dict) else None
    if isinstance(on, str):
        return {on: {}}
    if isinstance(on, list):
        return {str(e): {} for e in on if isinstance(e, (str, int))}
    if isinstance(on, dict):
        return {str(k): (v if isinstance(v, dict) else {}) for k, v in on.items()}
    return {}


def iter_jobs(workflow: Dict[str, Any]):
    """Yield (job_name, job) for every job that is a mapping."""
    jobs = workflow.get("jobs", {})
    if not isinstance(jobs, dict):
        return
    for job_name, job in jobs.items():
        if isinstance(job, dict):
            yield job_name, job


def iter_steps(workflow: Dict[str, Any]):
    """Yield (job_name, step) for every step that is a mapping."""
    for job_name, job in iter_jobs(workflow):
        for step in job.get("steps", []) or []:
            if isinstance(step, dict):
                yield job_name, step


def iter_run_steps(workflow: Dict[str, Any]):
    """Yield (job_name, step, run_text) for every step with a string run command."""
    for job_name, step in iter_steps(workflow):
        run = step.get("run", "")
        if isinstance(run, str) and run:
            yield job_name, step, run


def iter_env_scopes(workflow: Dict[str, Any]):
    """Yield (scope_label, job_name, step, env_dict) for every env: block."""
    top_env = workflow.get("env", {})
    if isinstance(top_env, dict):
        yield ("workflow", None, None, top_env)
    for job_name, job in iter_jobs(workflow):
        job_env = job.get("env", {})
        if isinstance(job_env, dict):
            yield ("job", job_name, None, job_env)
        for step in job.get("steps", []) or []:
            if isinstance(step, dict):
                step_env = step.get("env", {})
                if isinstance(step_env, dict):
                    yield ("step", job_name, step, step_env)


def is_truthy(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() in ("true", "1", "yes", "on"))


def event_inputs(workflow: Dict[str, Any], event: str) -> Dict[str, Any]:
    """Return the ``inputs`` mapping of workflow_dispatch / workflow_call (never None)."""
    inputs = on_events(workflow).get(event, {}).get("inputs")
    return inputs if isinstance(inputs, dict) else {}


def input_used_in_run_command(workflow: Dict[str, Any], input_name: str) -> bool:
    """Return True if ${{ inputs.<input_name> }} is interpolated inside any run: command.

    Direct interpolation of a workflow input into a shell command is the actual
    code-injection sink. Using the input elsewhere (an ``if:`` condition, an
    action ``with:`` parameter, an ``env:`` value) is not equivalent, so callers
    must not treat mere presence of the input anywhere in the workflow as a hit.
    """
    pattern = re.compile(
        r'\$\{\{[^}]*\b(?:github\.event\.)?inputs\.' + re.escape(input_name) + r'\b[^}]*\}\}'
    )
    return any(pattern.search(run) for _, _, run in iter_run_steps(workflow))
