"""A public repository's workflow that uses both self-hosted runners and deployment environments.

Environments carry their own secrets and deployment rights, which become
reachable from code running on the shared runner.
"""
from rules.github_actions.helpers.runners import is_self_hosted
from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="public_repo_self_hosted_environment",
    severity="high",
    category="Self-Hosted Runners",
    locate=["runs-on"],
)


def _uses_environment(workflow) -> bool:
    for _, job in iter_jobs(workflow):
        if job.get("environment"):
            return True
        if any(isinstance(step, dict) and step.get("environment") for step in job.get("steps", []) or []):
            return True
    return False


@RULE.check
def check(workflow, is_public_repo=False):
    if not is_public_repo or not any(is_self_hosted(job.get("runs-on", "")) for _, job in iter_jobs(workflow)):
        return []
    if not _uses_environment(workflow):
        return []
    return [RULE.issue("Self-hosted runner in public repository has environment access, creating potential privilege escalation risk.")]
