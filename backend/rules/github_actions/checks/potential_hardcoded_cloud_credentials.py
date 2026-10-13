"""Literal cloud keys in run commands.

Only a *literal* value is a finding: ``aws configure set aws_access_key_id "$KEY"``
or a ``${{ secrets.X }}`` reference is the correct way to pass a key.
"""
import re

from rules.github_actions.helpers.secrets import find_cloud_credential_line
from rules.github_actions.helpers.workflow import iter_steps
from rules.registry import Rule

RULE = Rule(
    id="potential_hardcoded_cloud_credentials",
    severity="critical",
    category="Secrets & Credentials",
)

AWS_KEY_ID = re.compile(r'\b(AKIA|ASIA)[0-9A-Z]{16}\b')
LITERAL_ASSIGNMENT = re.compile(
    r'(aws_access_key_id|aws_secret_access_key|azure_client_secret)["\']?\s*[=:\s]\s*["\']?(?![$"\'{])[A-Za-z0-9/+=]{16,}',
    re.IGNORECASE,
)


@RULE.check
def check(workflow):
    issues = []
    for job_name, step in iter_steps(workflow):
        run = step.get("run", "")
        if isinstance(run, str) and (AWS_KEY_ID.search(run) or LITERAL_ASSIGNMENT.search(run)):
            step_name = step.get("name", "unnamed")
            issues.append(RULE.issue(
                f"Job '{job_name}' appears to contain hardcoded cloud credentials in a run command. This is a critical security vulnerability.",
                job=job_name,
                step=step_name,
                evidence={"job": job_name, "step": step_name},
            ))
    return issues


RULE.line_finder(find_cloud_credential_line)
