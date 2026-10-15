"""Submodules of pull request code fetched in a privileged workflow.

A pull request can edit ``.gitmodules``, so it chooses the URLs a submodule
fetch reaches. Fetching them under ``pull_request_target`` or
``workflow_run`` makes the runner request any host the attacker names
(cloud metadata endpoints, internal registries, the Kubernetes API on a
self-hosted runner), and sends along whatever credentials git is configured
with for the matching host: the persisted ``GITHUB_TOKEN`` header, or a token
rewritten into ``url.*.insteadOf``.
"""
import re

from rules.github_actions.helpers.triggers import (checkout_targets_untrusted_code, is_checkout, runs_untrusted_code,
                                                   steps_after_untrusted_checkout)
from rules.github_actions.helpers.workflow import is_truthy, iter_jobs
from rules.common.lines import find_line_in_job
from rules.registry import Rule

RULE = Rule(
    id="untrusted_submodule_checkout",
    severity="high",
    severities=("critical",),
    category="Workflow Security",
)

SUBMODULE_COMMAND_RE = re.compile(r'\bgit\s+(?:submodule\s+(?:update|init|sync|foreach)|clone\s[^\n]*--recurse-submodules|'
                                  r'(?:pull|fetch|checkout)\s[^\n]*--recurse-submodules)')


def fetches_submodules(step):
    with_params = step.get("with") if isinstance(step.get("with"), dict) else {}
    submodules = with_params.get("submodules")
    if is_checkout(step) and (is_truthy(submodules) or str(submodules).lower() == "recursive"):
        return f"actions/checkout submodules: {submodules}"
    run = step.get("run")
    if isinstance(run, str):
        match = SUBMODULE_COMMAND_RE.search(run)
        if match:
            return " ".join(match.group(0).split())
    return None


@RULE.check
def check(workflow):
    issues = []
    for job_name, job in iter_jobs(workflow):
        events = runs_untrusted_code(workflow, job)
        if not events:
            continue
        steps = [s for s in job.get("steps", []) or [] if isinstance(s, dict)]
        # The untrusted checkout itself can fetch submodules, as can any later step.
        candidates = [s for s in steps if is_checkout(s) and checkout_targets_untrusted_code(s.get("with"))][:1]
        candidates += list(steps_after_untrusted_checkout(job))
        for step in candidates:
            how = fetches_submodules(step)
            if not how:
                continue
            with_params = step.get("with") if isinstance(step.get("with"), dict) else {}
            persisted = is_checkout(step) and str(with_params.get("persist-credentials", True)).lower() != "false"
            step_name = step.get("name", "unnamed")
            issues.append(RULE.issue(
                f"Job '{job_name}' fetches submodules of pull request code under {', '.join(events)} ({how}, step: '{step_name}'). "
                "The pull request's .gitmodules chooses the URLs, letting it make the runner request internal hosts or "
                "cloud metadata and send git's configured credentials to repositories it picks.",
                severity="critical" if persisted and "pull_request_target" in events else "high",
                job=job_name,
                step=step_name,
                evidence={"job": job_name, "step": step_name, "fetch": how, "triggers": events,
                          "credentials_persisted": persisted},
                recommendation="Do not fetch submodules of untrusted code in privileged workflows. If they are needed, check out "
                               "the base branch's .gitmodules, set persist-credentials: false, and allow only known URLs.",
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_line_in_job(content, issue.get("job"), "submodule", "actions/checkout")
