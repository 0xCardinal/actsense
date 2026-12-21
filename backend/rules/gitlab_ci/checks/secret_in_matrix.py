"""Credentials placed in ``parallel:matrix`` values.

Matrix values become part of each generated job's name and configuration and
are shown in the pipeline UI, so they are not treated as secrets.
"""
from rules.gitlab_ci.helpers.pipeline import iter_jobs
from rules.gitlab_ci.helpers.secrets import is_secret_name, referenced_variables, token_format
from rules.registry import Rule

RULE = Rule(
    id="secret_in_matrix",
    severity="high",
    category="Secrets & Identity",
    locate=["matrix"],
)


def _matrix_values(matrix):
    for entry in matrix if isinstance(matrix, list) else []:
        for key, values in (entry.items() if isinstance(entry, dict) else []):
            for value in values if isinstance(values, list) else [values]:
                yield str(key), str(value)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        parallel = job.get("parallel")
        if not isinstance(parallel, dict):
            continue
        found = sorted({
            key for key, value in _matrix_values(parallel.get("matrix"))
            if is_secret_name(key) or token_format(value) or any(is_secret_name(n) for n in referenced_variables(value))
        })
        if found:
            issues.append(RULE.issue(
                f"Job '{job_name}' puts credentials in its parallel:matrix ({', '.join(found)}).",
                job=job_name,
                evidence={"job": job_name, "matrix_keys": found},
                recommendation="Keep matrix values to non-sensitive dimensions (versions, platforms). Read secrets from masked CI/CD variables inside the job, selecting them by the matrix value if needed.",
            ))
    return issues
