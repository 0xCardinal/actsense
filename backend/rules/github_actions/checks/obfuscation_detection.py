"""Run commands that hide what they execute.

Single escapes are everyday terminal colouring (``printf '\\033[31m'``); only
runs of escapes, decode-and-eval and similar encodings are reported.
``"${arr[*]}"`` is ordinary bash array expansion and is not flagged.
"""
import re

from rules.github_actions.helpers.actions import check_composite_steps
from rules.github_actions.helpers.workflow import iter_steps
from rules.registry import Rule

RULE = Rule(
    id="obfuscation_detection",
    severity="high",
    severities=("critical", "medium"),
    category="Advanced Threats",
    locate=["run:"],
)

PATTERNS = [
    (r'\beval\s*["\']?\$\(.*base64.*\)', 'Base64 decoded eval', 'critical'),
    (r'\$\(\$\(.*\)\)', 'Nested command substitution', 'medium'),
    (r'(\\x[0-9a-f]{2}){4,}', 'Hex-encoded characters', 'medium'),
    (r'\$\{[^}]*#[^}]*\$\{\{[^}]*\}\}[^}]*\}', 'Parameter expansion with user input pattern removal', 'high'),
    (r'\|\s*xxd\s+-r', 'Hex decode pipeline', 'high'),
    (r'(\\[0-3][0-7]{2}){4,}', 'Octal escape sequences', 'medium'),
]


@RULE.check
def check(workflow):
    issues = []
    for job_name, step in iter_steps(workflow):
        run = step.get("run", "")
        if not isinstance(run, str):
            continue
        for pattern, description, severity in PATTERNS:
            if re.search(pattern, run, re.IGNORECASE):
                issues.append(RULE.issue(
                    f"Job '{job_name}' contains obfuscation pattern: {description}. This may hide malicious code.",
                    severity=severity, job=job_name, step=step.get("name", "unnamed"),
                    evidence={"job": job_name, "step": step.get("name", "unnamed"), "pattern": description},
                ))
                break
    return issues


@RULE.action_check
def check_composite(action_yml, action_ref):
    return check_composite_steps(check, action_yml, action_ref)
