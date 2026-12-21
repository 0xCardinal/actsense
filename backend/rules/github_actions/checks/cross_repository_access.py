"""actions/checkout of a repository other than the one being audited.

The job's token and secrets meet code from another repository, whose owners
the audited repository does not control.
"""
from rules.github_actions.helpers.workflow import iter_steps
from rules.registry import Rule

RULE = Rule(
    id="cross_repository_access",
    severity="high",
    category="Best Practices",
    locate=["actions/checkout"],
)


@RULE.check
def check(workflow, current_repo=None):
    if not current_repo:
        return []
    issues = []
    for job_name, step in iter_steps(workflow):
        if "actions/checkout" not in step.get("uses", ""):
            continue
        with_params = step.get("with", {})
        repo = str(with_params["repository"]) if with_params and "repository" in with_params else ""
        if repo and not repo.startswith("${{") and repo.lower() != current_repo.lower():
            issues.append(RULE.issue(
                f"Job '{job_name}' accesses a different repository: {repo}. This may have security implications.",
                job=job_name,
                step=step.get("name", "unnamed"),
                repository=repo,
                evidence={"job": job_name, "step": step.get("name", "unnamed"), "repository": repo},
            ))
    return issues
