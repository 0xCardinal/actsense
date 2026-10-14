"""Docker-in-Docker services, which need a privileged runner.

``docker:dind`` only works when the runner starts containers in privileged
mode, which gives the job root on the runner host. On a shared or long-lived
runner that host also serves other projects.
"""
import re

from rules.gitlab_ci.helpers.pipeline import iter_images, iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="docker_in_docker_service",
    severity="high",
    category="Runners & Isolation",
    locate=["dind", "services"],
)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        dind = [image for image, _, source in iter_images(job) if source == "service" and re.search(r"\bdind\b", image)]
        if dind:
            issues.append(RULE.issue(
                f"Job '{job_name}' runs a Docker-in-Docker service ({dind[0]}), which requires a privileged runner.",
                job=job_name,
                evidence={"job": job_name, "service": dind[0]},
                recommendation="Build images without a privileged daemon (Kaniko, Buildah, BuildKit rootless). If DinD is unavoidable, run it only on a dedicated, ephemeral runner used by no other project, and never for merge request pipelines from untrusted contributors.",
            ))
    return issues
