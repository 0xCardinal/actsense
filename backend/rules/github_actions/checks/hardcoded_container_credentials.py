"""Hardcoded registry credentials on job containers and services."""
from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="hardcoded_container_credentials",
    severity="high",
    category="Secrets & Credentials",
    locate=["credentials", "password"],
)


def _is_hardcoded(value) -> bool:
    # A secret/expression reference is fine; a literal string is not.
    return isinstance(value, str) and value != "" and "${{" not in value


@RULE.check
def check(workflow):
    issues = []

    def check_credentials(creds, job_name, source, service_name=""):
        if not isinstance(creds, dict):
            return
        # Only the password is a secret; a hardcoded username is not a finding.
        if _is_hardcoded(creds.get("password")):
            where = f"service '{service_name}'" if source == "service" else "container"
            issues.append(RULE.issue(
                f"Job '{job_name}' hardcodes the {where} registry password. Credentials committed to a workflow are exposed to anyone with read access and to git history.",
                job=job_name,
                evidence={"job": job_name, "source": source, "service_name": service_name, "field": "password"},
                recommendation="Store registry credentials in GitHub Secrets and reference them as ${{ secrets.NAME }} instead of hardcoding them.",
            ))

    for job_name, job in iter_jobs(workflow):
        container = job.get("container")
        if isinstance(container, dict):
            check_credentials(container.get("credentials"), job_name, "container")
        services = job.get("services", {})
        if isinstance(services, dict):
            for svc_name, svc in services.items():
                if isinstance(svc, dict):
                    check_credentials(svc.get("credentials"), job_name, "service", svc_name)

    return issues
