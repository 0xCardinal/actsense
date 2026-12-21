"""Self-hosted runners whose token can write to everything.

A compromised job on a persistent runner with a write-all token can change
code, releases and settings across the repository.
"""
from rules.github_actions.helpers.permissions import effective_permissions
from rules.github_actions.helpers.runners import is_self_hosted
from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="self_hosted_runner_write_all",
    severity="critical",
    category="Self-Hosted Runners",
    locate=["self-hosted", "runs-on"],
)


def _is_write_all(permissions) -> bool:
    return permissions == "write-all" or (
        isinstance(permissions, dict)
        and permissions.get("contents") == "write"
        and all(v == "write" for v in permissions.values())
    )


@RULE.check
def check(workflow):
    issues = []
    for job_name, job in iter_jobs(workflow):
        runs_on = job.get("runs-on", "")
        if is_self_hosted(runs_on) and _is_write_all(effective_permissions(workflow, job)):
            issues.append(RULE.issue(
                f"Self-hosted runner in job '{job_name}' has write-all permissions, creating excessive privilege risk.",
                job=job_name,
                evidence={"job": job_name, "runner": runs_on},
            ))
    return issues
