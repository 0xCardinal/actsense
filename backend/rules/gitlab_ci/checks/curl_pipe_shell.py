"""Downloads piped straight into a shell.

Whatever the server returns runs as code in the job, with its variables and
tokens, with no chance to review or verify it.
"""
import re

from rules.gitlab_ci.helpers.pipeline import iter_script_lines
from rules.registry import Rule

RULE = Rule(
    id="curl_pipe_shell",
    severity="critical",
    category="Supply Chain",
    locate=["curl", "wget"],
)

PATTERNS = [
    (r'\b(curl|wget)\b[^|]*\|\s*(sudo\s+(-\S+\s+)*)?(/(usr/)?bin/)?(ba|z|da)?sh\b', 'download piped to a shell'),
    (r'\b(ba|z)?sh\s+(-c\s+)?["\']?\$\(\s*(curl|wget)\b', 'shell running a downloaded script'),
    (r'\b(curl|wget)\b[^|]*\|\s*(python3?|perl|ruby|node)\b', 'download piped to an interpreter'),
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
                f"Job '{job_name}' runs a {description}.",
                job=job_name,
                evidence={"job": job_name, "pattern": description, "command": line.strip()[:200]},
                recommendation="Download to a file, verify its checksum or signature against a pinned value, then run it. Better, install the tool from a pinned package or bake it into a pinned image.",
            ))
    return issues
