"""Risky network or container operations on a self-hosted runner.

Piping a download into a shell or running privileged containers on a
persistent runner can compromise the runner for every later job.
"""
import re

from rules.github_actions.helpers.runners import is_self_hosted
from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="self_hosted_runner_network_risk",
    severity="high",
    category="Self-Hosted Runners",
    locate=["run:"],
)

NETWORK_RISKS = [
    (r'curl.*\|\s*(sudo\s+)?(ba)?sh\b', 'curl piped to shell'),
    (r'wget.*\|\s*(sudo\s+)?(ba)?sh\b', 'wget piped to shell'),
    (r'Invoke-WebRequest.*\|\s*iex', 'PowerShell download and execute'),
    (r'docker\s+run.*--privileged', 'Docker with privileged mode'),
    (r'docker\s+run.*--cap-add', 'Docker with additional capabilities'),
]


@RULE.check
def check(workflow):
    issues = []
    for job_name, job in iter_jobs(workflow):
        if not is_self_hosted(job.get("runs-on", "")):
            continue
        for step in job.get("steps", []) or []:
            if not isinstance(step, dict):
                continue
            run = step.get("run", "")
            if not isinstance(run, str):
                continue
            for pattern, description in NETWORK_RISKS:
                if re.search(pattern, run, re.IGNORECASE):
                    issues.append(RULE.issue(
                        f"Self-hosted runner in job '{job_name}' performs risky network operations: {description}. This could compromise the runner environment.",
                        job=job_name,
                        step=step.get("name", "unnamed"),
                        evidence={"job": job_name, "step": step.get("name", "unnamed"), "pattern": description},
                    ))
                    break  # Only report once per step
    return issues
