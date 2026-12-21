"""Bulk exposure of the entire secrets context.

``${{ toJson(secrets) }}`` (and equivalents) serializes every secret into a
single value, exposing all credentials to a step that should only need one.
"""
import re

from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="excessive_secret_exposure",
    severity="high",
    category="Secrets & Credentials",
    locate=["toJson"],
)

# toJson(secrets) / toJSON( secrets ) anywhere in the expression.
TO_JSON_SECRETS = re.compile(r'tojson\s*\(\s*secrets\s*\)', re.IGNORECASE)


@RULE.check
def check(workflow):
    issues = []

    def scan_value(value, job_name, step, location):
        if isinstance(value, str) and TO_JSON_SECRETS.search(value):
            step_name = step.get("name", "unnamed") if isinstance(step, dict) else None
            where = f"step: '{step_name}', " if step_name else ""
            scope = f"Job '{job_name}'" if job_name else "The workflow"
            issues.append(RULE.issue(
                f"{scope} serializes the entire secrets context with toJson(secrets) ({where}{location}). This exposes every secret instead of only the ones it needs.",
                job=job_name,
                step=step_name,
                evidence={"job": job_name, "step": step_name, "location": location},
                recommendation="Pass only the individual secrets a step needs, by name. Avoid toJson(secrets).",
            ))

    def scan_env(env, job_name, step, location):
        if isinstance(env, dict):
            for v in env.values():
                scan_value(v, job_name, step, location)

    scan_env(workflow.get("env"), None, None, "workflow_env")
    for job_name, job in iter_jobs(workflow):
        scan_env(job.get("env"), job_name, None, "job_env")
        for step in job.get("steps", []) or []:
            if not isinstance(step, dict):
                continue
            scan_value(step.get("run", ""), job_name, step, "run_command")
            scan_env(step.get("env"), job_name, step, "environment_variable")
            with_params = step.get("with", {})
            if isinstance(with_params, dict):
                for v in with_params.values():
                    scan_value(v, job_name, step, "action_parameter")

    return issues
