"""Secrets interpolated into run commands on a self-hosted runner.

On a persistent runner the expanded secret can be left behind in process
lists, shell history or logs for the next job to find.
"""
from rules.github_actions.helpers.runners import is_self_hosted
from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="self_hosted_runner_secrets_in_run",
    severity="high",
    category="Self-Hosted Runners",
    locate=["run:"],
)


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
            # Normalize whitespace and use substring checks to avoid regex complexity on untrusted input.
            normalized_run = "".join(run.lower().split())
            if "${{secrets." in normalized_run and "}}" in normalized_run:
                issues.append(RULE.issue(
                    f"Self-hosted runner in job '{job_name}' uses secrets directly in run commands. Secrets may be exposed in process lists or logs.",
                    job=job_name,
                    step=step.get("name", "unnamed"),
                    evidence={"job": job_name, "step": step.get("name", "unnamed")},
                ))
    return issues
