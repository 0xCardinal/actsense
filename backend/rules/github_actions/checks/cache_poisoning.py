"""Cache usage in workflows triggered by untrusted events.

When a workflow that runs in a privileged context (``pull_request_target``,
``workflow_run``) also restores/saves a cache, attacker-controlled code from a
fork can poison the cache, which later trusted runs will consume.
"""
from rules.github_actions.helpers.workflow import iter_steps, on_events
from rules.registry import Rule

RULE = Rule(
    id="cache_poisoning",
    severity="high",
    category="Advanced Threats",
    locate=["cache"],
)


@RULE.check
def check(workflow):
    issues = []
    dangerous = set(on_events(workflow)) & {"pull_request_target", "workflow_run"}
    if not dangerous:
        return issues

    # Caching can be explicit (actions/cache) or implicit (cache: input on common
    # setup-* actions).
    for job_name, step in iter_steps(workflow):
        uses = str(step.get("uses", "")).lower()
        with_params = step.get("with", {}) if isinstance(step.get("with"), dict) else {}
        uses_cache = "actions/cache" in uses or (
            uses.startswith("actions/setup-") and "cache" in with_params
        )
        if uses_cache:
            issues.append(RULE.issue(
                f"Job '{job_name}' uses caching in a workflow triggered by {', '.join(sorted(dangerous))} (step: '{step.get('name', 'unnamed')}'). Untrusted code from a fork can poison the cache for later trusted runs.",
                job=job_name,
                step=step.get("name", "unnamed"),
                evidence={
                    "job": job_name,
                    "step": step.get("name", "unnamed"),
                    "trigger": sorted(dangerous),
                    "action": step.get("uses", ""),
                },
                recommendation="Avoid restoring or saving caches in workflows triggered by pull_request_target or workflow_run, or gate the caching steps so they never run on untrusted code.",
            ))
    return issues
