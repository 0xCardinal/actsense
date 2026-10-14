"""Credentials written to a ``dotenv`` report artifact.

The dotenv file is stored as a job artifact and its values become variables in
later jobs, so the secret outlives the job and spreads to every consumer.
"""
import re

from rules.gitlab_ci.helpers.pipeline import iter_jobs, job_script
from rules.gitlab_ci.helpers.secrets import is_secret_name, referenced_variables
from rules.registry import Rule

RULE = Rule(
    id="secret_in_dotenv_report",
    severity="high",
    category="Secrets & Identity",
    locate=["dotenv"],
)


def _dotenv_files(job):
    artifacts = job.get("artifacts")
    reports = artifacts.get("reports") if isinstance(artifacts, dict) else None
    dotenv = reports.get("dotenv") if isinstance(reports, dict) else None
    return [dotenv] if isinstance(dotenv, str) else [f for f in dotenv if isinstance(f, str)] if isinstance(dotenv, list) else []


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        files = _dotenv_files(job)
        if not files:
            continue
        leaked = set()
        for line in job_script(job):
            if any(re.search(r'>>?\s*["\']?' + re.escape(f) + r'\b', line) for f in files):
                leaked |= {name for name in referenced_variables(line.split(">")[0]) if is_secret_name(name)}
        if leaked:
            issues.append(RULE.issue(
                f"Job '{job_name}' writes {', '.join(sorted(leaked))} into its dotenv report.",
                job=job_name,
                evidence={"job": job_name, "variables": sorted(leaked), "dotenv": files},
                recommendation="Keep credentials out of dotenv reports. Give each job that needs a secret its own CI/CD variable, and pass only non-sensitive values (versions, URLs) through dotenv.",
            ))
    return issues
