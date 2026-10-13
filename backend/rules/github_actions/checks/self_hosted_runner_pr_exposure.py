"""Self-hosted runners that run pull requests in a public repository.

Anyone can open a pull request from a fork, so this lets strangers execute
code on your runner.
"""
from rules.github_actions.helpers.runners import is_self_hosted
from rules.github_actions.helpers.workflow import iter_jobs, on_events
from rules.registry import Rule

RULE = Rule(
    id="self_hosted_runner_pr_exposure",
    severity="critical",
    category="Self-Hosted Runners",
    locate=["self-hosted", "runs-on"],
)


@RULE.check
def check(workflow, is_public_repo=False):
    events = on_events(workflow)
    if not is_public_repo or not ("pull_request" in events or "pull_request_target" in events):
        return []
    issues = []
    for job_name, job in iter_jobs(workflow):
        runs_on = job.get("runs-on", "")
        if is_self_hosted(runs_on):
            issues.append(RULE.issue(
                f"Self-hosted runner in job '{job_name}' is exposed to pull requests in a public repository. This allows potential code execution from forks.",
                job=job_name,
                evidence={"job": job_name, "runner": runs_on},
            ))
    return issues
