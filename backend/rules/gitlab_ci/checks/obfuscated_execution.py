"""Encoded payloads that are decoded and executed.

Base64 or hex decoded straight into a shell hides what the job runs from
reviewers and scanners, a common way to slip malicious code into CI.
"""
import re

from rules.gitlab_ci.helpers.pipeline import iter_script_lines
from rules.registry import Rule

RULE = Rule(
    id="obfuscated_execution",
    severity="critical",
    category="Supply Chain",
    locate=["base64", "xxd"],
)

PATTERNS = [
    (r'\bbase64\s+(-d|--decode|-D)\b[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b', 'base64-decoded content piped to a shell'),
    (r'\beval\s+["\']?\$\(.*\bbase64\s+(-d|--decode|-D)', 'eval of base64-decoded content'),
    (r'\bxxd\s+-r\b[^|]*\|\s*(ba|z)?sh\b', 'hex-decoded content piped to a shell'),
    (r'\bpython3?\s+-c\s+["\'].*(b64decode|exec\()', 'Python exec of decoded content'),
]


@RULE.pipeline_check
def check(pipeline):
    issues = []
    reported = set()
    for job_name, line in iter_script_lines(pipeline):
        description = next((d for pattern, d in PATTERNS if re.search(pattern, line, re.IGNORECASE)), None)
        if description and job_name not in reported:
            reported.add(job_name)
            issues.append(RULE.issue(
                f"Job '{job_name}' executes {description}.",
                job=job_name,
                evidence={"job": job_name, "pattern": description},
                recommendation="Replace encoded payloads with readable, reviewed scripts kept in the repository. Treat unexplained encoded execution as a possible compromise.",
            ))
    return issues
