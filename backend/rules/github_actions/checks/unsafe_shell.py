"""A custom bash template (``bash {0}``) that drops ``-e``.

``shell: bash`` already runs ``bash --noprofile --norc -eo pipefail {0}``; only
a custom template can lose errexit, so failing commands go unnoticed.
"""
import re

from rules.github_actions.helpers.workflow import iter_steps
from rules.registry import Rule

RULE = Rule(
    id="unsafe_shell",
    severity="medium",
    category="Workflow Security",
    locate=["run:"],
)


def _drops_errexit(shell) -> bool:
    return (
        isinstance(shell, str)
        and "{0}" in shell
        and bool(re.search(r'\bbash\b', shell))
        and not re.search(r'\s-[a-z]*e', shell)
        and "errexit" not in shell
    )


@RULE.check
def check(workflow):
    issues = []
    for job_name, step in iter_steps(workflow):
        shell = step.get("shell", "")
        if isinstance(step.get("run", ""), str) and _drops_errexit(shell):
            issues.append(RULE.issue(
                f"Job '{job_name}' uses bash without -e flag. Errors may not be caught, leading to unexpected behavior.",
                job=job_name,
                step=step.get("name", "unnamed"),
                evidence={"job": job_name, "step": step.get("name", "unnamed"), "shell": shell},
            ))
    return issues
