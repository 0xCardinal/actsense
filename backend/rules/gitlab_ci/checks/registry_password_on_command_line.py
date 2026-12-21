"""Container registry passwords passed as command-line arguments.

``docker login -p`` puts the password in the process list and shell history,
and a literal one in the repository.
"""
import re

from rules.gitlab_ci.helpers.pipeline import iter_script_lines
from rules.registry import Rule

RULE = Rule(
    id="registry_password_on_command_line",
    severity="high",
    category="Tokens & Permissions",
    locate=["login"],
)

LOGIN_WITH_PASSWORD = re.compile(r'\b(docker|podman|buildah|skopeo|crane|helm\s+registry)\s+(auth\s+)?login\b.*\s(-p|--password)(\s|=)(?!.*--password-stdin)')


@RULE.pipeline_check
def check(pipeline):
    issues = []
    reported = set()
    for job_name, line in iter_script_lines(pipeline):
        if LOGIN_WITH_PASSWORD.search(line) and job_name not in reported:
            reported.add(job_name)
            issues.append(RULE.issue(
                f"Job '{job_name}' passes a registry password on the command line.",
                job=job_name,
                evidence={"job": job_name, "command": re.sub(r'(-p|--password)(\s|=)\S+', r'\1\2***', line.strip())[:200]},
                recommendation='Pipe the password on stdin: echo "$CI_REGISTRY_PASSWORD" | docker login -u "$CI_REGISTRY_USER" --password-stdin "$CI_REGISTRY". Prefer the per-job CI_REGISTRY_* or CI_JOB_TOKEN credentials over stored passwords.',
            ))
    return issues
