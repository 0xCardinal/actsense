"""Container images built from pull request code in a privileged workflow.

``docker build`` runs every ``RUN`` instruction of the Dockerfile it is given.
When the build context is a fork's pull request checked out under
``pull_request_target`` or ``workflow_run``, the attacker writes those
instructions, and they run on the runner with its network, the Docker
socket, and whatever the build is passed as build arguments or secrets.
"""
import re

from rules.github_actions.helpers.triggers import runs_untrusted_code, steps_after_untrusted_checkout
from rules.github_actions.helpers.workflow import iter_jobs
from rules.common.lines import find_line_in_job
from rules.registry import Rule

RULE = Rule(
    id="untrusted_docker_build",
    severity="critical",
    severities=("high",),
    category="Workflow Security",
)

BUILD_COMMAND_RE = re.compile(
    r'(?<![\w-])(docker\s+(?:buildx\s+)?(?:build|bake)|docker[\s-]compose\s+(?:[^\n]*\s)?(?:build|up\s[^\n]*--build)|'
    r'buildah\s+(?:bud|build)|podman\s+build|nerdctl\s+build|/kaniko/executor|kaniko\s|img\s+build)\b'
)
BUILD_ACTIONS = ("docker/build-push-action", "docker/bake-action", "redhat-actions/buildah-build",
                 "aevea/action-kaniko", "int128/kaniko-action")


def build_in_step(step):
    """The build command or action a step runs, or None."""
    uses = str(step.get("uses", "") or "").lower()
    for action in BUILD_ACTIONS:
        if uses.startswith(action):
            return action
    run = step.get("run")
    if isinstance(run, str):
        match = BUILD_COMMAND_RE.search(run)
        if match:
            return " ".join(match.group(1).split())
    return None


@RULE.check
def check(workflow):
    issues = []
    for job_name, job in iter_jobs(workflow):
        events = runs_untrusted_code(workflow, job)
        if not events:
            continue
        for step in steps_after_untrusted_checkout(job):
            builder = build_in_step(step)
            if not builder:
                continue
            step_name = step.get("name", "unnamed")
            issues.append(RULE.issue(
                f"Job '{job_name}' builds a container image ({builder}) from pull request code under {', '.join(events)} "
                f"(step: '{step_name}'). The pull request's Dockerfile RUN instructions execute on the runner with the "
                "workflow's network access, Docker socket and build secrets.",
                severity="critical" if "pull_request_target" in events or "issue_comment" in events else "high",
                job=job_name,
                step=step_name,
                builder=builder,
                evidence={"job": job_name, "step": step_name, "builder": builder, "triggers": events},
                recommendation="Build pull request images in a pull_request workflow with no secrets and a read-only token; "
                               "only build trusted refs where secrets, registry credentials or a write token are present.",
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    builder = issue.get("builder", "")
    return find_line_in_job(content, issue.get("job"), builder, builder.split()[0] if builder else "", "build")
