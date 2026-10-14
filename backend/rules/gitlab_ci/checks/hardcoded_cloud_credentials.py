"""Literal cloud access keys in variables or scripts.

A committed AWS key or Azure client secret gives direct access to the cloud
account outside GitLab.
"""
import re

from rules.common.lines import find_line_number
from rules.gitlab_ci.helpers.pipeline import iter_script_lines, iter_variable_blocks
from rules.registry import Rule

RULE = Rule(
    id="hardcoded_cloud_credentials",
    severity="critical",
    category="Secrets & Identity",
)

AWS_KEY_ID = re.compile(r'\b(AKIA|ASIA)[0-9A-Z]{16}\b')
LITERAL_ASSIGNMENT = re.compile(
    r'(aws_secret_access_key|azure_client_secret)["\']?\s*[=:\s]\s*["\']?(?![$"\'{])[A-Za-z0-9/+=]{16,}', re.IGNORECASE)
SECRET_VARIABLES = ("AWS_SECRET_ACCESS_KEY", "AZURE_CLIENT_SECRET")


def _has_literal_key(text: str) -> bool:
    return bool(AWS_KEY_ID.search(text) or LITERAL_ASSIGNMENT.search(text))


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, variables in iter_variable_blocks(pipeline):
        for name, value in variables.items():
            literal_secret = name in SECRET_VARIABLES and value and "$" not in value
            if literal_secret or _has_literal_key(value):
                issues.append(RULE.issue(
                    f"{'Job ' + repr(job_name) if job_name else 'The pipeline'} sets cloud credential variable {name} to a literal value.",
                    job=job_name,
                    evidence={"job": job_name, "variable": name},
                    recommendation="Revoke the key, remove it from the file, and use OIDC (id_tokens) to obtain short-lived cloud credentials instead.",
                ))
    reported = set()
    for job_name, line in iter_script_lines(pipeline):
        if _has_literal_key(line) and job_name not in reported:
            reported.add(job_name)
            issues.append(RULE.issue(
                f"Job '{job_name}' has a literal cloud access key in its script.",
                job=job_name,
                evidence={"job": job_name},
                recommendation="Revoke the key, remove it from the file, and use OIDC (id_tokens) to obtain short-lived cloud credentials instead.",
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    variable = issue["evidence"].get("variable")
    if variable:
        return find_line_number(content, variable, issue.get("job"))
    return find_line_number(content, "AKIA", issue.get("job")) or find_line_number(content, "secret", issue.get("job"))
