"""Build and release jobs that modify files in place.

In-place or destructive file operations during a build are where a compromised
step would tamper with the artifact, and nothing verifies the result.
"""
from rules.github_actions.helpers.shell import iter_shell_command_tokens
from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="no_file_tampering_protection",
    severity="low",
    category="Supply Chain Security",
    locate=["run:"],
)

# Build/release-style jobs are identified by the job name rather than a
# substring match against the whole serialized job (which matched far too eagerly).
BUILD_KEYWORDS = ("build", "deploy", "release", "publish", "package")


def _has_file_tamper_command(run: str) -> bool:
    """Detect in-place or destructive file mutation commands without regex backtracking."""
    for tokens in iter_shell_command_tokens(run):
        if tokens and tokens[0] == "sudo":
            tokens = tokens[1:]
        if not tokens:
            continue
        command = tokens[0]
        if command in ("sed", "perl") and any(t == "-i" or t.startswith("-i") for t in tokens[1:]):
            return True
        if command == "rm" and any(t.startswith("-") and ("r" in t or "f" in t) for t in tokens[1:]):
            return True
        if command in ("mv", "cp", "install", "truncate", "dd", "tee"):
            return True
    return False


@RULE.check
def check(workflow):
    issues = []
    for job_name, job in iter_jobs(workflow):
        if not any(keyword in str(job_name).lower() for keyword in BUILD_KEYWORDS):
            continue
        for step in job.get("steps", []) or []:
            if not isinstance(step, dict):
                continue
            run = step.get("run", "")
            if isinstance(run, str) and _has_file_tamper_command(run):
                issues.append(RULE.issue(
                    f"Build job '{job_name}' modifies files, which could be tampered with during build. File tampering protection should be implemented.",
                    job=job_name,
                    evidence={"job": job_name},
                ))
                break
    return issues
