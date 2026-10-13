"""Run commands that clone or call other repositories."""
import re

from rules.github_actions.helpers.workflow import iter_steps
from rules.registry import Rule

RULE = Rule(
    id="cross_repository_access_command",
    severity="high",
    category="Best Practices",
    locate=["run:"],
)

PATTERNS = [
    (r'gh\s+repo\s+clone\s+[^/]+/[^/\s]+', 'GitHub CLI repo clone'),
    (r'git\s+clone\s+https://github\.com/[^/]+/[^/\s]+', 'Git clone from GitHub'),
    (r'curl.*api\.github\.com/repos/[^/]+/[^/\s]+', 'GitHub API repository access'),
]


@RULE.check
def check(workflow):
    issues = []
    for job_name, step in iter_steps(workflow):
        run = step.get("run", "")
        if not isinstance(run, str):
            continue
        description = next((d for pattern, d in PATTERNS if re.search(pattern, run, re.IGNORECASE)), None)
        if description:
            issues.append(RULE.issue(
                f"Job '{job_name}' accesses external repositories via command: {description}. This may have security implications.",
                job=job_name,
                step=step.get("name", "unnamed"),
                evidence={"job": job_name, "step": step.get("name", "unnamed"), "pattern": description},
            ))
    return issues
