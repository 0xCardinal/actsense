"""Deploy, publish, release and signing jobs (informational).

These are the jobs whose activity needs an audit trail. Weak keywords such as
"token", "secret", "artifact", "upload" and "download" are deliberately not
used: they appear in almost every non-trivial job.
"""
import re

from rules.github_actions.helpers.workflow import iter_jobs
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="insufficient_audit_logging",
    severity="low",
    category="Best Practices",
)

SENSITIVE_JOB_KEYWORDS = ("deploy", "publish", "release", "sign", "provision")
SENSITIVE_COMMAND = re.compile(
    r'\b('
    r'docker\s+push|npm\s+publish|yarn\s+publish|twine\s+upload|'
    r'gh\s+release|helm\s+(install|upgrade)|terraform\s+apply|'
    r'kubectl\s+apply|cosign\s+sign|gpg\s+--sign|aws\s+deploy'
    r')\b',
    re.IGNORECASE,
)


def _is_sensitive(job_name, job) -> bool:
    if any(kw in job_name.lower() for kw in SENSITIVE_JOB_KEYWORDS):
        return True
    return any(
        isinstance(step, dict) and isinstance(step.get("run", ""), str) and SENSITIVE_COMMAND.search(step.get("run", ""))
        for step in job.get("steps", []) or []
    )


@RULE.check
def check(workflow):
    return [
        RULE.issue(
            f"Job '{job_name}' performs sensitive operations that should have detailed audit logging. Insufficient logging makes forensic analysis difficult.",
            job=job_name,
            evidence={"job": job_name},
        )
        for job_name, job in iter_jobs(workflow)
        if _is_sensitive(job_name, job)
    ]


@RULE.line_finder
def find_line(issue, content):
    return find_line_number(content, issue.get("job", ""))
