"""Jobs that clone another repository and use it without checking out a fixed commit.

The job runs whatever that repository's branch holds at the time, outside the
review of this project.
"""
import re

from rules.gitlab_ci.helpers.pipeline import iter_jobs, job_script
from rules.registry import Rule

RULE = Rule(
    id="unpinned_repository_clone",
    severity="high",
    category="Supply Chain",
    locate=["git clone"],
)

CLONE = re.compile(r'\bgit\s+clone\b.*?(https?://\S+|git@\S+)')
FIXED_COMMIT = re.compile(r'\bgit\s+(-C\s+\S+\s+)?((checkout|reset\s+--hard|switch\s+--detach)\s+["\']?[0-9a-f]{40}\b|fetch\b.*\b[0-9a-f]{40}\b)')


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        script = "\n".join(job_script(job))
        clones = [m.group(1) for m in CLONE.finditer(script)]
        if clones and not FIXED_COMMIT.search(script):
            issues.append(RULE.issue(
                f"Job '{job_name}' clones {', '.join(clones)} without checking out a fixed commit.",
                job=job_name,
                evidence={"job": job_name, "repositories": clones},
                recommendation="Check out the full commit SHA you reviewed after cloning (git checkout <sha>), or include the code as a pinned dependency.",
            ))
    return issues
