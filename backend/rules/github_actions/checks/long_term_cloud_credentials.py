"""Static cloud keys used instead of OIDC federation.

Only secret material counts: AZURE_CLIENT_ID / AZURE_TENANT_ID are also what
azure/login uses *with* OIDC, so they are not evidence of a static key.
Reported as long_term_{aws,azure,gcp}_credentials.
"""
from rules.github_actions.helpers.secrets import find_cloud_credential_line
from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="long_term_cloud_credentials",
    severity="high",
    category="Secrets & Credentials",
    types=("long_term_aws_credentials", "long_term_azure_credentials", "long_term_gcp_credentials"),
)

ENV_KEYS = (
    ("aws", "AWS", ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")),
    ("azure", "Azure", ("AZURE_CLIENT_SECRET", "AZURE_CREDENTIALS")),
    ("gcp", "GCP", ("GCP_SA_KEY", "GOOGLE_CREDENTIALS", "GCP_CREDENTIALS", "GOOGLE_APPLICATION_CREDENTIALS")),
)
# Action inputs that take a static key (the OIDC variants of these actions
# use role-to-assume / workload_identity_provider / client-id instead).
ACTION_INPUTS = (
    ("aws", "AWS", ("aws-access-key-id", "aws-secret-access-key"), "aws-actions/configure-aws-credentials"),
    ("azure", "Azure", ("creds", "client-secret"), "azure/login"),
    ("gcp", "GCP", ("credentials_json", "service_account_key"), "google-github-actions/auth"),
)


def _issue(kind, provider, job_name, step_name, where):
    return RULE.issue(
        f"Job '{job_name}' uses long-term {provider} credentials ({where}) instead of OIDC. Long-term credentials are less secure and harder to rotate.",
        type=f"long_term_{kind}_credentials",
        job=job_name,
        step=step_name,
        evidence={
            "job": job_name,
            "step": step_name,
            "location": where,
            "credential_type": f"{provider} long-term credentials",
        },
    )


@RULE.check
def check(workflow):
    issues = []

    def scan_env(env, job_name, step_name, scope, reported):
        if not isinstance(env, dict):
            return
        for kind, provider, keys in ENV_KEYS:
            hit = next((k for k in keys if k in env), None)
            if hit and (kind, step_name) not in reported:
                reported.add((kind, step_name))
                issues.append(_issue(kind, provider, job_name, step_name, f"{scope} env {hit}"))

    for job_name, job in iter_jobs(workflow):
        reported = set()
        scan_env(job.get("env"), job_name, None, "job", reported)
        for step in job.get("steps", []) or []:
            if not isinstance(step, dict):
                continue
            step_name = step.get("name", "unnamed")
            scan_env(step.get("env"), job_name, step_name, "step", reported)
            with_params = step.get("with") if isinstance(step.get("with"), dict) else {}
            uses = str(step.get("uses", "")).lower()
            for kind, provider, keys, action_hint in ACTION_INPUTS:
                hit = next((k for k in keys if with_params.get(k)), None)
                if hit and action_hint in uses and (kind, step_name) not in reported:
                    reported.add((kind, step_name))
                    issues.append(_issue(kind, provider, job_name, step_name, f"input '{hit}'"))

    # Workflow-level env applies to every job.
    scan_env(workflow.get("env"), "(workflow)", None, "workflow", set())
    return issues


RULE.line_finder(find_cloud_credential_line)
