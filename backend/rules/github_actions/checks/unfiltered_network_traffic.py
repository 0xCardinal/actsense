"""Outbound network connections with no egress filtering (informational).

If a step or dependency is compromised, nothing restricts where it can send
credentials or data.
"""
import re

from rules.github_actions.helpers.workflow import iter_steps
from rules.registry import Rule

RULE = Rule(
    id="unfiltered_network_traffic",
    severity="low",
    category="Supply Chain Security",
    locate=["curl", "wget"],
)

NETWORK_PATTERNS = [
    r'\bcurl\s+.*https?://',
    r'\bwget\s+.*https?://',
    r'(^|[\s;|&])nc\s+\S+\s+\d+',
    r'\bncat\s+\S+\s+\d+',
    r'\bssh\s+(\S+\s+)*\S+@\S+',
]


@RULE.check
def check(workflow):
    issues = []
    for job_name, step in iter_steps(workflow):
        run = step.get("run", "")
        if not isinstance(run, str):
            continue
        if any(re.search(pattern, run, re.IGNORECASE) for pattern in NETWORK_PATTERNS):
            issues.append(RULE.issue(
                f"Job '{job_name}' makes outbound network connections with no egress filtering configured. If a step or dependency is compromised, nothing restricts where it can send credentials or data.",
                job=job_name,
                step=step.get("name", "unnamed"),
                evidence={"job": job_name, "step": step.get("name", "unnamed")},
            ))
    return issues
