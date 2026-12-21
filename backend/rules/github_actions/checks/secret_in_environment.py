"""Secrets placed in the environment of an untrusted action's step.

Passing a secret to a step through a step-scoped env var is the recommended
pattern, so this is only reported when the step runs an action from an
untrusted publisher, which can read and send every variable it is given.
"""
from rules.github_actions.helpers.actions import is_untrusted_action
from rules.github_actions.helpers.workflow import iter_steps
from rules.registry import Rule

RULE = Rule(
    id="secret_in_environment",
    severity="high",
    category="Secrets & Credentials",
)


@RULE.check
def check(workflow):
    issues = []
    for job_name, step in iter_steps(workflow):
        uses = step.get("uses", "")
        env = step.get("env", {})
        if not (uses and is_untrusted_action(uses) and env):
            continue
        env_key = next((k for k, v in env.items() if isinstance(v, str) and "secrets." in v), None)
        if env_key:
            issues.append(RULE.issue(
                f"Job '{job_name}' exposes secret in environment variable '{env_key}'. Secrets in environment variables may be logged or visible.",
                job=job_name,
                step=step.get("name", "unnamed"),
                env_key=env_key,
                evidence={"job": job_name, "step": step.get("name", "unnamed"), "env_key": env_key},
            ))
    return issues
