"""``GIT_DEPTH: 0`` fetches the whole repository history.

History can hold secrets that were removed from the current tree, and a
compromised job or leaked workspace exposes all of it.
"""
from rules.gitlab_ci.helpers.pipeline import iter_variable_blocks
from rules.registry import Rule

RULE = Rule(
    id="full_git_history",
    severity="low",
    category="Workflow & Triggers",
    locate=["GIT_DEPTH"],
)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, variables in iter_variable_blocks(pipeline):
        if variables.get("GIT_DEPTH", "").strip() == "0":
            where = f"Job '{job_name}'" if job_name else "The pipeline"
            issues.append(RULE.issue(
                f"{where} sets GIT_DEPTH: 0 and fetches the full git history.",
                job=job_name,
                evidence={"job": job_name, "GIT_DEPTH": "0"},
                recommendation="Use a shallow clone (the default depth, or GIT_DEPTH: 1) and fetch full history only in the jobs that need it.",
            ))
    return issues
