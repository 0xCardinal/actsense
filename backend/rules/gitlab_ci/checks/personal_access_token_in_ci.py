"""Jobs that call GitLab with a personal access token instead of the job token.

A personal or long-lived project token outlives the job and carries its owner's
access to every project they can reach. ``CI_JOB_TOKEN`` expires with the job.
"""
import re

from rules.gitlab_ci.helpers.pipeline import iter_jobs, job_script, job_variables
from rules.gitlab_ci.helpers.secrets import referenced_variables
from rules.registry import Rule

RULE = Rule(
    id="personal_access_token_in_ci",
    severity="high",
    category="Tokens & Permissions",
    locate=["PRIVATE-TOKEN", "oauth2:", "TOKEN"],
)

PAT_HEADER = re.compile(r'PRIVATE-TOKEN\s*:', re.IGNORECASE)
PAT_NAMES = re.compile(r'^(GITLAB_(API_)?TOKEN|GL_TOKEN|GITLAB_PAT|.*PERSONAL_ACCESS_TOKEN.*|.*_PAT)$')
OAUTH_CLONE = re.compile(r'oauth2:\$\{?([A-Za-z_][A-Za-z0-9_]*)')


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        script = job_script(job)
        names = {name for line in script for name in referenced_variables(line) if PAT_NAMES.match(name)}
        names |= {name for line in script for name in OAUTH_CLONE.findall(line) if name != "CI_JOB_TOKEN"}
        names |= {name for name in job_variables(pipeline, job) if PAT_NAMES.match(name)}
        uses_header = any(PAT_HEADER.search(line) and "CI_JOB_TOKEN" not in line for line in script)
        if names or uses_header:
            issues.append(RULE.issue(
                f"Job '{job_name}' authenticates to GitLab with a long-lived token" + (f" ({', '.join(sorted(names))})" if names else " (PRIVATE-TOKEN header)") + ".",
                job=job_name,
                evidence={"job": job_name, "variables": sorted(names), "private_token_header": uses_header},
                recommendation="Use $CI_JOB_TOKEN (JOB-TOKEN header, or gitlab-ci-token:$CI_JOB_TOKEN for git) and add this project to the target's job token allowlist. If a stored token is unavoidable, use a project access token with the narrowest role, scopes and expiry.",
            ))
    return issues
