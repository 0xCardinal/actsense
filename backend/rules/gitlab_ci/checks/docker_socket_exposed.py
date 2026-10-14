"""Jobs that talk to the runner host's Docker daemon through its socket.

Access to ``/var/run/docker.sock`` lets a job start a privileged container
that mounts the host filesystem: root on the runner, and every other job on it.
"""
from rules.gitlab_ci.helpers.pipeline import iter_jobs, job_script, job_variables
from rules.registry import Rule

RULE = Rule(
    id="docker_socket_exposed",
    severity="critical",
    category="Runners & Isolation",
    locate=["docker.sock"],
)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        via_variable = any("docker.sock" in value for value in job_variables(pipeline, job).values())
        via_script = any("/var/run/docker.sock" in line for line in job_script(job))
        if via_variable or via_script:
            issues.append(RULE.issue(
                f"Job '{job_name}' uses the runner host's Docker socket.",
                job=job_name,
                evidence={"job": job_name, "in_variables": via_variable, "in_script": via_script},
                recommendation="Do not bind the host Docker socket into jobs. Build with a rootless builder, or with Docker-in-Docker on a dedicated ephemeral runner.",
            ))
    return issues
