"""Secrets referenced in a matrix strategy.

Every matrix combination, and every log line that prints the matrix values,
gets the secret.
"""
from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="secrets_in_matrix",
    severity="critical",
    category="Secrets & Credentials",
    locate=["matrix:"],
)


def job_matrix(job):
    strategy = job.get("strategy", {})
    return strategy.get("matrix", {}) if isinstance(strategy, dict) else strategy


@RULE.check
def check(workflow):
    issues = []
    for job_name, job in iter_jobs(workflow):
        matrix = job_matrix(job)
        if matrix and "${{" in str(matrix) and "secrets" in str(matrix):
            issues.append(RULE.issue(
                f"Job '{job_name}' uses secrets in matrix strategy. Secrets are exposed to all matrix job combinations, creating a critical security vulnerability.",
                job=job_name,
                evidence={"job": job_name},
            ))
    return issues
