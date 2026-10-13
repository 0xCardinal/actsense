"""A job that mixes ``self-hosted`` with GitHub-hosted runner labels.

GitHub may route such a job to a hosted runner, or an attacker who registers a
self-hosted runner advertising the hosted label could intercept it.
"""
from rules.github_actions.helpers.runners import runner_labels
from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="runner_label_confusion",
    severity="high",
    category="Self-Hosted Runners",
    locate=["runs-on"],
)

# Generic OS labels like `linux`/`windows`/`macos` are legitimate, expected
# self-hosted labels and are intentionally NOT flagged.
HOSTED_LABELS = {"ubuntu-latest", "windows-latest", "macos-latest"}


@RULE.check
def check(workflow):
    issues = []
    for job_name, job in iter_jobs(workflow):
        runs_on = job.get("runs-on", "")
        if not runs_on:
            continue
        runner_set = set(runner_labels(runs_on))
        # Only relevant when the job targets a self-hosted runner.
        if not any("self-hosted" in r for r in runner_set):
            continue
        collisions = sorted(runner_set & HOSTED_LABELS)
        if collisions:
            issues.append(RULE.issue(
                f"Job '{job_name}' combines a self-hosted runner with GitHub-hosted runner label(s) {', '.join(collisions)} in the same runs-on. This is ambiguous and can be exploited via runner label confusion.",
                job=job_name,
                runner=runs_on,
                evidence={"job": job_name, "runner": runs_on, "confusing_labels": collisions},
            ))
    return issues
