"""Run commands that execute user-controlled input as shell code.

Critical for eval / ``sh -c`` / echo-into-shell of event text; high for command
substitution of event data and for download-and-pipe commands that also use
user-controlled context.
"""
import re

from rules.github_actions.helpers.injection import has_risky_context
from rules.github_actions.helpers.workflow import iter_steps
from rules.registry import Rule

RULE = Rule(
    id="shell_injection",
    severity="critical",
    severities=("high",),
    category="Workflow Security",
    locate=["run:"],
)

HIGH_RISK_PATTERNS = [
    (r'eval.*\$\{\{\s*(github\.event\.(issue\.(title|body)|pull_request\.(title|body)|comment\.body)|github\.head_ref)', 'eval with direct user input'),
    (r'(bash|sh|zsh)\s+-c\s+["\'].*\$\{\{\s*(github\.event\.(issue|pull_request|comment)|github\.head_ref)', 'Shell -c with user-controlled input'),
    (r'echo.*\$\{\{\s*(github\.event\.(issue|pull_request|comment)|github\.head_ref).*\|\s*(bash|sh|zsh)', 'Echo piping user input to shell'),
]
MEDIUM_RISK_PATTERNS = [
    (r'\$\([^)]*\$\{\{\s*github\.event\.[^}]*\}\}[^)]*\)', 'Command substitution with user input'),
]
# Dangerous commands fed with user input (piping into an interpreter).
PIPED_TO_SHELL_PATTERNS = [
    (r'\bcurl\b.*\|\s*(sudo\s+)?(ba|z)?sh\b', 'curl piped to bash'),
    (r'\bwget\b.*\|\s*(sudo\s+)?(ba|z)?sh\b', 'wget piped to shell'),
    (r'\becho\b.*\|\s*(sudo\s+)?(ba|z)?sh\b', 'echo piped to shell'),
    (r'\bprintf\b.*\|\s*(sudo\s+)?(ba|z)?sh\b', 'printf piped to bash'),
]


def _first_match(patterns, run):
    return next((description for pattern, description in patterns if re.search(pattern, run, re.IGNORECASE)), None)


@RULE.check
def check(workflow):
    issues = []
    for job_name, step in iter_steps(workflow):
        run = step.get("run", "")
        if not isinstance(run, str):
            continue
        step_name = step.get("name", "unnamed")
        evidence = {"job": job_name, "step": step_name}

        description = _first_match(HIGH_RISK_PATTERNS, run)
        if description:
            issues.append(RULE.issue(
                f"Job '{job_name}' contains shell injection vulnerability: {description}. User input is executed directly in shell context.",
                job=job_name, step=step_name, evidence={**evidence, "pattern": description},
            ))
        description = _first_match(MEDIUM_RISK_PATTERNS, run)
        if description:
            issues.append(RULE.issue(
                f"Job '{job_name}' contains potential shell injection: {description}. GitHub Actions expressions are used in command substitution.",
                severity="high", job=job_name, step=step_name, evidence={**evidence, "pattern": description},
            ))
        description = _first_match(PIPED_TO_SHELL_PATTERNS, run) if has_risky_context(run) else None
        if description:
            issues.append(RULE.issue(
                f"Job '{job_name}' executes dangerous shell command with user-controlled input: {description}",
                severity="high", job=job_name, step=step_name, evidence={**evidence, "pattern": description},
            ))
    return issues
