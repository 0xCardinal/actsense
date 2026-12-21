"""Matrices with more than 100 combinations.

Size is only knowable for a literal matrix (a ``fromJSON(...)`` matrix is a
string). ``include`` adds combinations; ``exclude`` is not subtracted.
"""
from rules.github_actions.checks.secrets_in_matrix import job_matrix
from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="large_matrix",
    severity="low",
    category="Best Practices",
    locate=["matrix:"],
)


def combinations(matrix: dict) -> int:
    total = 1
    for key, values in matrix.items():
        if key not in ("include", "exclude"):
            total *= len(values) if isinstance(values, list) else 1
    if isinstance(matrix.get("include"), list):
        total += len(matrix["include"])
    return total


@RULE.check
def check(workflow):
    issues = []
    for job_name, job in iter_jobs(workflow):
        matrix = job_matrix(job)
        if not matrix or not isinstance(matrix, dict):
            continue
        total = combinations(matrix)
        if total > 100:
            issues.append(RULE.issue(
                f"Job '{job_name}' has large matrix with {total} combinations. Large matrices may impact performance and costs.",
                job=job_name,
                combinations=total,
                evidence={"job": job_name, "combinations": total},
            ))
    return issues
