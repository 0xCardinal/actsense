"""Pipelines that never scan for committed secrets.

Without secret detection, a credential pushed to the repository is not
noticed until someone abuses it. A security policy can enforce the scan from
outside this file, which actsense cannot see.
"""
import re

from rules.gitlab_ci.helpers.pipeline import iter_includes, iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="secret_detection_missing",
    severity="medium",
    category="Secrets & Identity",
)

SCANNER_INCLUDE = re.compile(r'secret[-_]?detection', re.IGNORECASE)
SCANNER_JOB = re.compile(r'secret[-_]?detection|gitleaks|trufflehog|detect-secrets', re.IGNORECASE)


@RULE.pipeline_check
def check(pipeline):
    jobs = list(iter_jobs(pipeline))
    if not jobs:
        return []
    if any(SCANNER_INCLUDE.search(str(include.get(key, ""))) for include in iter_includes(pipeline)
           for key in ("template", "component", "file", "local", "remote")):
        return []
    if any(SCANNER_JOB.search(name) or SCANNER_JOB.search(" ".join(map(str, job.get("script", []) if isinstance(job.get("script"), list) else [job.get("script", "")])))
           for name, job in jobs):
        return []
    return [RULE.issue(
        "The pipeline does not run secret detection. Committed credentials will not be caught.",
        recommendation="Include the Secret-Detection template (include: template: Jobs/Secret-Detection.gitlab-ci.yml) or the secret detection component, or enforce it with a scan execution policy. Run a full-history scan once after enabling it.",
    )]
