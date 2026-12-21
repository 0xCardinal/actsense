"""``parallel:matrix`` that expands to more than 100 jobs.

Large fan-out ties up runners and raises cost, and when its dimensions come
from inputs or variables a caller can exhaust shared runner capacity.
"""
from rules.gitlab_ci.helpers.pipeline import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="large_parallel_matrix",
    severity="low",
    category="Workflow & Triggers",
    locate=["matrix"],
)


def combinations(matrix) -> int:
    total = 0
    for entry in matrix if isinstance(matrix, list) else []:
        if isinstance(entry, dict):
            count = 1
            for values in entry.values():
                count *= len(values) if isinstance(values, list) else 1
            total += count
    return total


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        parallel = job.get("parallel")
        total = combinations(parallel.get("matrix")) if isinstance(parallel, dict) else 0
        if total > 100:
            issues.append(RULE.issue(
                f"Job '{job_name}' expands to {total} parallel jobs.",
                job=job_name,
                combinations=total,
                evidence={"job": job_name, "combinations": total},
                recommendation="Reduce the matrix dimensions, split it into scheduled pipelines, or run the full matrix only on the default branch.",
            ))
    return issues
