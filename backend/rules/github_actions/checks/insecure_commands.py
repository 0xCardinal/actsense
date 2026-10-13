"""Re-enabling of deprecated, injectable workflow commands.

Setting ``ACTIONS_ALLOW_UNSECURE_COMMANDS: true`` re-enables the deprecated
``set-env`` and ``add-path`` stdout commands, which let any printed line define
environment variables or modify PATH — a direct injection sink equivalent to
writing to ``$GITHUB_ENV``/``$GITHUB_PATH``.
"""
import re

from rules.github_actions.helpers.actions import check_composite_steps
from rules.github_actions.helpers.workflow import is_truthy, iter_env_scopes, iter_run_steps
from rules.registry import Rule

RULE = Rule(
    id="insecure_commands",
    severity="high",
    category="Workflow Security",
    locate=["ACTIONS_ALLOW_UNSECURE_COMMANDS", "::set-env", "::add-path"],
)

DEPRECATED_COMMAND = re.compile(r'::(set-env|add-path)\s', re.IGNORECASE)


@RULE.check
def check(workflow):
    issues = []

    for scope, job_name, step, env in iter_env_scopes(workflow):
        if "ACTIONS_ALLOW_UNSECURE_COMMANDS" in env and is_truthy(env["ACTIONS_ALLOW_UNSECURE_COMMANDS"]):
            step_name = step.get("name", "unnamed") if isinstance(step, dict) else None
            issues.append(RULE.issue(
                f"ACTIONS_ALLOW_UNSECURE_COMMANDS is enabled at the {scope} level" + (f" (job '{job_name}')" if job_name else "") + ". This re-enables the deprecated set-env/add-path stdout commands, allowing any printed output to inject environment variables or modify PATH.",
                job=job_name,
                step=step_name,
                evidence={"scope": scope, "job": job_name, "step": step_name},
                recommendation="Remove ACTIONS_ALLOW_UNSECURE_COMMANDS and migrate to the $GITHUB_ENV / $GITHUB_PATH environment files with validated input.",
            ))

    # Also flag direct use of the deprecated stdout commands themselves.
    for job_name, step, run in iter_run_steps(workflow):
        if DEPRECATED_COMMAND.search(run):
            issues.append(RULE.issue(
                f"Job '{job_name}' uses a deprecated set-env/add-path stdout command (step: '{step.get('name', 'unnamed')}'). These commands are an injection sink and are disabled unless ACTIONS_ALLOW_UNSECURE_COMMANDS is set.",
                job=job_name,
                step=step.get("name", "unnamed"),
                evidence={"job": job_name, "step": step.get("name", "unnamed")},
                recommendation="Replace set-env/add-path with the $GITHUB_ENV / $GITHUB_PATH environment files and validate any user-controllable values.",
            ))

    return issues


@RULE.action_check
def check_composite(action_yml, action_ref):
    return check_composite_steps(check, action_yml, action_ref)
