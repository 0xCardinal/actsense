"""Run commands that smuggle the GITHUB_TOKEN past log masking or into git config."""
import re

from rules.github_actions.helpers.workflow import iter_steps
from rules.registry import Rule

RULE = Rule(
    id="token_permission_escalation",
    severity="high",
    category="Permissions & Access Control",
    locate=["run:"],
)

ESCALATION_PATTERNS = [
    # Encoding the token defeats log masking -- the classic exfiltration
    # step. Ordinary use of the token (an Authorization header, gh CLI) is
    # not escalation and is intentionally not matched.
    (r'(GITHUB_TOKEN|github\.token|secrets\.[A-Z0-9_]*TOKEN).*\|\s*(base64|xxd|od|rev)\b', 'token encoded to bypass log masking'),
    (r'\bbase64\b.*<<<\s*["\']?\$\{?(GITHUB_TOKEN|GH_TOKEN)', 'token encoded to bypass log masking'),
    (r'git\s+config.*credential.*helper.*token', 'Git credential helper with token'),
]


@RULE.check
def check(workflow):
    issues = []
    for job_name, step in iter_steps(workflow):
        run = step.get("run", "")
        if not isinstance(run, str):
            continue
        for pattern, description in ESCALATION_PATTERNS:
            if re.search(pattern, run, re.IGNORECASE):
                issues.append(RULE.issue(
                    f"Job '{job_name}' contains pattern that could be used to escalate token permissions: {description}",
                    job=job_name,
                    step=step.get("name", "unnamed"),
                    evidence={"job": job_name, "step": step.get("name", "unnamed"), "pattern": description},
                ))
                break  # Only report once per step
    return issues
