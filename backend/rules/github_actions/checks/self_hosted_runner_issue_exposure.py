"""Self-hosted runners triggered by issue or discussion events in a public repository.

Anyone can open an issue or comment, so these triggers let outsiders start
jobs on your runner.
"""
from rules.github_actions.helpers.runners import is_self_hosted
from rules.github_actions.helpers.workflow import iter_jobs, on_events
from rules.registry import Rule

RULE = Rule(
    id="self_hosted_runner_issue_exposure",
    severity="high",
    category="Self-Hosted Runners",
    locate=["self-hosted", "runs-on"],
)

ISSUE_EVENTS = ("issues", "issue_comment", "discussion", "discussion_comment")


@RULE.check
def check(workflow, is_public_repo=False):
    events = on_events(workflow)
    if not is_public_repo or not any(e in events for e in ISSUE_EVENTS):
        return []
    issues = []
    for job_name, job in iter_jobs(workflow):
        runs_on = job.get("runs-on", "")
        if is_self_hosted(runs_on):
            issues.append(RULE.issue(
                f"Self-hosted runner in job '{job_name}' can be triggered by issue events in a public repository, allowing potential abuse.",
                job=job_name,
                evidence={"job": job_name, "runner": runs_on},
            ))
    return issues
