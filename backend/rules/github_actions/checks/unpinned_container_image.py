"""Job containers, service containers and ``docker://`` steps on a mutable tag.

Images are pinned only by an ``@sha256:`` digest. Images chosen at runtime by
an expression are skipped.
"""
from rules.github_actions.helpers.workflow import iter_jobs
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="unpinned_container_image",
    severity="medium",
    category="Action Pinning & Immutability",
)


def _images(job):
    """(image, source, service_name, step_name) for every image a job uses."""
    container = job.get("container")
    if isinstance(container, str):
        yield container, "container", "", ""
    elif isinstance(container, dict):
        yield container.get("image", ""), "container", "", ""
    services = job.get("services", {})
    if isinstance(services, dict):
        for svc_name, svc in services.items():
            if isinstance(svc, str):
                yield svc, "service", svc_name, ""
            elif isinstance(svc, dict):
                yield svc.get("image", ""), "service", svc_name, ""
    for step in job.get("steps", []) or []:
        if isinstance(step, dict) and isinstance(step.get("uses", ""), str) and step.get("uses", "").startswith("docker://"):
            yield step["uses"], "docker_action", "", step.get("name", "unnamed")


@RULE.check
def check(workflow):
    issues = []
    for job_name, job in iter_jobs(workflow):
        for image, source, service_name, step_name in _images(job):
            if not image or not isinstance(image, str) or image.startswith("${{") or "@sha256:" in image:
                continue
            if source == "service":
                context = f"service '{service_name}' in job"
            elif source == "docker_action":
                context = f"Docker action step '{step_name}' in job"
            else:
                context = "job"
            issues.append(RULE.issue(
                f"Container image '{image}' used by {context} '{job_name}' is not pinned to a digest. Mutable tags can be overwritten, leading to supply chain attacks.",
                job=job_name,
                step=step_name or None,
                evidence={"image": image, "job": job_name, "source": source, "service_name": service_name, "step": step_name},
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    image = issue.get("evidence", {}).get("image", "")
    return (find_line_number(content, image, issue.get("job", ""))
            or (issue.get("step") and find_line_number(content, image, issue.get("step", "")))
            or find_line_number(content, image)
            or find_line_number(content, "image:", issue.get("job", "")))
