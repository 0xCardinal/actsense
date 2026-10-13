"""Downloads piped straight into a shell.

Whatever the server returns runs as code, with no chance to review or verify
it. Piping into a checksum tool (``| sha256sum``) is the opposite and is not
flagged.
"""
import re

from rules.github_actions.helpers.actions import check_composite_steps
from rules.github_actions.helpers.workflow import iter_steps
from rules.registry import Rule

RULE = Rule(
    id="malicious_curl_pipe_bash",
    severity="critical",
    category="Advanced Threats",
    locate=["run:"],
)

PATTERNS = [
    (r'\bcurl\s+.*\|\s*(sudo\s+(-\S+\s+)*)?(bash|sh|zsh)\b', 'curl piped to shell'),
    (r'\bwget\s+.*\|\s*(sudo\s+(-\S+\s+)*)?(bash|sh|zsh)\b', 'wget piped to shell'),
    (r'\bcurl\s+.*\|\s*(sudo\s+(-\S+\s+)*)?/(usr/)?bin/(bash|sh|zsh)\b', 'curl piped to absolute shell path'),
    (r'\bwget\s+.*\|\s*(sudo\s+(-\S+\s+)*)?/(usr/)?bin/(bash|sh|zsh)\b', 'wget piped to absolute shell path'),
    (r'(ba|z)?sh\s+(-c\s+)?["\']?\$\(\s*(curl|wget)\b', 'shell executing downloaded script via command substitution'),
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
                f"Job '{job_name}' contains {description}. This pattern can execute malicious code downloaded from the internet.",
                job=job_name, step=step.get("name", "unnamed"),
                evidence={"job": job_name, "step": step.get("name", "unnamed"), "pattern": description},
            ))
    return issues


@RULE.action_check
def check_composite(action_yml, action_ref):
    return check_composite_steps(check, action_yml, action_ref)
