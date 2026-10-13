"""Pull-request workflows that trigger other workflows.

Dispatching another workflow from a PR-triggered run can reach deployment
jobs without going through the environment's protection rules.
"""
import re

from rules.github_actions.helpers.workflow import iter_steps, on_events
from rules.registry import Rule

RULE = Rule(
    id="environment_bypass_risk",
    severity="high",
    category="Best Practices",
    locate=["run:"],
)

BYPASS_PATTERNS = [
    (r'gh\s+workflow\s+run', 'GitHub CLI workflow run'),
    (r'repository_dispatch', 'repository_dispatch event'),
    (r'workflow_dispatch', 'workflow_dispatch event'),
]


@RULE.check
def check(workflow):
    issues = []
    events = on_events(workflow)
    if "pull_request" not in events and "pull_request_target" not in events:
        return issues

    for job_name, step in iter_steps(workflow):
        run = step.get("run", "")
        if not isinstance(run, str):
            continue
        for pattern, description in BYPASS_PATTERNS:
            if re.search(pattern, run, re.IGNORECASE):
                issues.append(RULE.issue(
                    f"Pull request triggered workflow may bypass environment protections via {description}",
                    job=job_name,
                    step=step.get("name", "unnamed"),
                    evidence={"job": job_name, "step": step.get("name", "unnamed"), "pattern": description},
                ))
                break  # Only report once per step
    return issues
