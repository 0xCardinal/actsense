"""Secrets interpolated directly into run commands.

Referencing ``${{ secrets.* }}`` directly inside a ``run:`` command risks
leaking the value into process listings, shell traces, or logs. Passing the
secret through a step ``env:`` variable is the recommended pattern. Self-hosted
runners are covered separately by check_self_hosted_runner_secrets.
"""
import re

from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="secrets_outside_env",
    severity="medium",
    category="Secrets & Credentials",
    locate=["secrets.", "run:"],
)

SECRET_REF = re.compile(r'\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}')


@RULE.check
def check(workflow):
    issues = []
    for job_name, job in iter_jobs(workflow):
        # Self-hosted runners have a dedicated, higher-severity check.
        if "self-hosted" in str(job.get("runs-on", "")).lower():
            continue
        for step in job.get("steps", []) or []:
            if not isinstance(step, dict):
                continue
            run = step.get("run", "")
            if isinstance(run, str) and SECRET_REF.search(run):
                issues.append(RULE.issue(
                    f"Job '{job_name}' references a secret directly in a run command (step: '{step.get('name', 'unnamed')}'). Secrets interpolated into shell commands can leak via process listings, traces, or logs.",
                    job=job_name,
                    step=step.get("name", "unnamed"),
                    evidence={"job": job_name, "step": step.get("name", "unnamed")},
                    recommendation="Pass the secret through a step env: variable and reference the env var in the command, e.g. env: { TOKEN: ${{ secrets.TOKEN }} } then use \"$TOKEN\".",
                ))
    return issues
