"""Artifacts that include credential files.

``.env`` files, keys, kubeconfigs and registry or package-manager credentials
uploaded as artifacts can be downloaded by anyone with access to the job.
"""
import re

from rules.gitlab_ci.helpers.pipeline import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="sensitive_files_in_artifacts",
    severity="critical",
    category="Artifacts & Cache",
    locate=["artifacts", "paths"],
)

SENSITIVE = re.compile(
    r'(^|/)(\.env(\..*)?|.*\.pem|.*\.key|.*\.p12|.*\.pfx|id_(rsa|ed25519|ecdsa)|kubeconfig|\.kube(/.*)?|'
    r'\.docker/config\.json|\.npmrc|\.pypirc|\.netrc|credentials(\.json)?|.*\.tfstate|.*\.tfplan|terraform\.tfvars)$',
    re.IGNORECASE)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        artifacts = job.get("artifacts")
        paths = artifacts.get("paths") if isinstance(artifacts, dict) and isinstance(artifacts.get("paths"), list) else []
        sensitive = [p for p in paths if isinstance(p, str) and SENSITIVE.search(p.strip())]
        if sensitive:
            issues.append(RULE.issue(
                f"Job '{job_name}' uploads credential files as artifacts: {', '.join(sensitive)}.",
                job=job_name,
                evidence={"job": job_name, "paths": sensitive},
                recommendation="Remove these files from artifacts:paths and rotate any credential that was uploaded. Pass secrets between jobs through protected CI/CD variables, not files.",
            ))
    return issues
