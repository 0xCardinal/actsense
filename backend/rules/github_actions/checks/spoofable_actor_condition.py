"""Security gates that rely on the spoofable actor context.

Conditions such as ``if: github.actor == 'dependabot[bot]'`` are not a reliable
trust boundary: the actor/triggering-actor is attacker-influenceable in several
trigger contexts, so gating privileged behaviour on it can be bypassed.
"""
import re

from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="spoofable_actor_condition",
    severity="medium",
    category="Workflow Security",
    locate=["github.actor", "if:"],
)

# Any use of the actor context inside a condition — direct comparison
# (== / !=) or via helpers such as contains(...) — is a spoofable gate.
ACTOR_CONDITION = re.compile(r'github\.(?:actor|triggering_actor)\b', re.IGNORECASE)


@RULE.check
def check(workflow):
    issues = []

    def scan(condition, job_name, step):
        if isinstance(condition, str) and ACTOR_CONDITION.search(condition):
            step_name = step.get("name", "unnamed") if isinstance(step, dict) else None
            issues.append(RULE.issue(
                f"Job '{job_name}' gates behaviour on github.actor/github.triggering_actor" + (f" (step: '{step_name}')" if step_name else "") + ". The actor context is spoofable in several trigger contexts and is not a reliable trust boundary.",
                job=job_name,
                step=step_name,
                evidence={"job": job_name, "step": step_name, "condition": condition.strip()[:200]},
                recommendation="Do not use github.actor as a security gate. Rely on event payload verification, permissions, environment protection rules, or GitHub App identity instead.",
            ))

    for job_name, job in iter_jobs(workflow):
        scan(job.get("if"), job_name, None)
        for step in job.get("steps", []) or []:
            if isinstance(step, dict):
                scan(step.get("if"), job_name, step)

    return issues
