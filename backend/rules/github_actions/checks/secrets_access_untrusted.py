"""Secrets passed to an action from a publisher outside the trusted list.

Trusted publishers are configured in ``backend/config.yaml``. Local actions
(``./``) and Docker images are not counted.
"""
from rules.github_actions.helpers.actions import action_display_name, is_untrusted_action
from rules.github_actions.helpers.workflow import iter_steps
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="secrets_access_untrusted",
    severity="medium",
    category="Secrets & Credentials",
)


@RULE.check
def check(workflow):
    issues = []
    for job_name, step in iter_steps(workflow):
        uses = step.get("uses", "")
        if not (uses and is_untrusted_action(uses)):
            continue
        secret_evidence = [
            f"{key}: {value}"
            for block in (step.get("with", {}), step.get("env", {})) if block
            for key, value in block.items() if isinstance(value, str) and "secrets." in value
        ]
        if secret_evidence:
            issues.append(RULE.issue(
                f"Job '{job_name}' passes secrets to untrusted action '{uses}'. This is a security risk.",
                job=job_name,
                step=step.get("name", "unnamed"),
                action=uses,
                evidence={"job": job_name, "step": step.get("name", "unnamed"), "action": uses, "secrets": secret_evidence},
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_line_number(content, action_display_name(issue["action"]))
