"""Jobs that authenticate to a cloud with static keys instead of OIDC.

Keys stored as CI/CD variables stay valid after the job ends, so one leak
gives lasting access. GitLab can issue a short-lived ID token per job instead.
"""
from rules.gitlab_ci.helpers.pipeline import iter_jobs, job_script, job_variables
from rules.gitlab_ci.helpers.secrets import referenced_variables
from rules.registry import Rule

RULE = Rule(
    id="long_lived_cloud_credentials",
    severity="high",
    category="Secrets & Identity",
    locate=["AWS_", "AZURE_", "GOOGLE_", "GCP_", "script"],
)

STATIC_KEYS = {
    "AWS_ACCESS_KEY_ID": "AWS", "AWS_SECRET_ACCESS_KEY": "AWS",
    "AZURE_CLIENT_SECRET": "Azure", "ARM_CLIENT_SECRET": "Azure",
    "GOOGLE_APPLICATION_CREDENTIALS": "GCP", "GOOGLE_CREDENTIALS": "GCP", "GCP_SERVICE_ACCOUNT_KEY": "GCP", "GCP_SA_KEY": "GCP",
}


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        if job.get("id_tokens"):
            continue
        used = set(job_variables(pipeline, job)) | {name for line in job_script(job) for name in referenced_variables(line)}
        keys = sorted(STATIC_KEYS.keys() & used)
        if keys:
            providers = sorted({STATIC_KEYS[k] for k in keys})
            issues.append(RULE.issue(
                f"Job '{job_name}' uses long-lived {', '.join(providers)} credentials ({', '.join(keys)}) and requests no OIDC ID token.",
                job=job_name,
                evidence={"job": job_name, "variables": keys, "providers": providers},
                recommendation="Add id_tokens: to the job and exchange the token for short-lived cloud credentials (AWS AssumeRoleWithWebIdentity, Azure workload identity federation, GCP workload identity federation). Scope the cloud trust policy to this project and protected refs.",
            ))
    return issues
