"""Jobs that run on self-hosted runners (informational).

Self-hosted runners persist between jobs and sit inside your network, so a
compromised job can tamper with the machine or reach internal services.
"""
from rules.github_actions.helpers.runners import is_self_hosted
from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="self_hosted_runner",
    severity="low",
    category="Self-Hosted Runners",
    locate=["self-hosted", "runs-on"],
)


@RULE.check
def check(workflow):
    issues = []
    for job_name, job in iter_jobs(workflow):
        runs_on = job.get("runs-on", "")
        if is_self_hosted(runs_on):
            issues.append(RULE.issue(
                f"Job '{job_name}' uses self-hosted runner '{runs_on}'. Self-hosted runners can be compromised and pose security risks.",
                job=job_name,
                **{"runs-on": runs_on},
                evidence={"job": job_name, "runner": runs_on},
            ))
    return issues
