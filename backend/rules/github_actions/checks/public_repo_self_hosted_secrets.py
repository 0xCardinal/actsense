"""A public repository's workflow that uses both self-hosted runners and secrets.

Fork pull requests and other outside triggers can run code on the runner,
where the secrets the workflow uses are within reach.
"""
from rules.github_actions.helpers.runners import is_self_hosted
from rules.github_actions.helpers.workflow import iter_jobs, iter_steps
from rules.registry import Rule

RULE = Rule(
    id="public_repo_self_hosted_secrets",
    severity="critical",
    category="Self-Hosted Runners",
    locate=["runs-on"],
)


def _mentions_secrets(value) -> bool:
    return isinstance(value, str) and "secrets." in value


def _uses_secrets(workflow) -> bool:
    for _, step in iter_steps(workflow):
        for block in (step.get("with", {}), step.get("env", {})):
            if isinstance(block, dict) and any(_mentions_secrets(v) for v in block.values()):
                return True
        if _mentions_secrets(step.get("run", "")):
            return True
    return False


@RULE.check
def check(workflow, is_public_repo=False):
    if not is_public_repo or not any(is_self_hosted(job.get("runs-on", "")) for _, job in iter_jobs(workflow)):
        return []
    if not _uses_secrets(workflow):
        return []
    return [RULE.issue("Self-hosted runner in public repository has access to secrets, creating potential exposure risk.")]
