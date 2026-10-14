"""Code injection into actions/github-script scripts and PowerShell run steps.

``${{ }}`` is substituted before the JavaScript or PowerShell is parsed, so
user-controllable context in either becomes source code.
"""
import re

from rules.github_actions.helpers.actions import check_composite_steps
from rules.github_actions.helpers.injection import has_risky_context
from rules.github_actions.helpers.workflow import iter_steps
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="script_injection",
    severity="critical",
    category="Workflow Security",
)

DANGEROUS_JS_PATTERNS = [
    (r'eval\s*\(\s*.*\$\{\{[^}]*\}\}.*\)', 'eval with user input'),
    (r'new\s+Function\s*\(\s*.*\$\{\{[^}]*\}\}.*\)', 'Function constructor with user input'),
    (r'require\s*\(\s*.*\$\{\{[^}]*\}\}.*\)', 'Dynamic require with user input'),
    (r'import\s*\(\s*.*\$\{\{[^}]*\}\}.*\)', 'Dynamic import with user input'),
    (r'exec\s*\(\s*.*\$\{\{[^}]*\}\}.*\)', 'exec with user input'),
    (r'spawn\s*\(\s*.*\$\{\{[^}]*\}\}.*\)', 'spawn with user input'),
]
POWERSHELL_PATTERNS = [
    (r'Invoke-Expression.*\$\{\{[^}]*\}\}', 'Invoke-Expression with user input'),
    (r'Invoke-Command.*\$\{\{[^}]*\}\}', 'Invoke-Command with user input'),
    (r'(^|[\s;(])&\s*\$\{\{[^}]*\}\}', 'Call operator with user input'),
    (r'(^|[\s;(])\.\s+\$\{\{[^}]*\}\}', 'Dot sourcing with user input'),
]
POWERSHELL_DESCRIPTIONS = {description for _, description in POWERSHELL_PATTERNS}


def github_script_injection(workflow):
    issues = []
    for job_name, step in iter_steps(workflow):
        uses = step.get("uses", "")
        with_params = step.get("with", {})
        if not (isinstance(uses, str) and "actions/github-script@" in uses and with_params and "script" in with_params):
            continue
        script = str(with_params["script"])
        step_name = step.get("name", "unnamed")
        if has_risky_context(script):
            issues.append(RULE.issue(
                f"Job '{job_name}' interpolates user-controllable context directly into an actions/github-script script. The value becomes JavaScript source; pass it through env: and read process.env instead.",
                job=job_name, step=step_name,
                evidence={"job": job_name, "step": step_name, "pattern": "expression interpolated into script"},
            ))
            continue
        for pattern, description in DANGEROUS_JS_PATTERNS:
            if re.search(pattern, script, re.IGNORECASE):
                issues.append(RULE.issue(
                    f"Job '{job_name}' contains JavaScript injection vulnerability in github-script action: {description}",
                    job=job_name, step=step_name,
                    evidence={"job": job_name, "step": step_name, "pattern": description},
                ))
                break
    return issues


def powershell_injection(workflow):
    issues = []
    for job_name, step in iter_steps(workflow):
        run = step.get("run", "")
        # Here dispatch/reusable-workflow inputs count too: Invoke-Expression
        # executes whatever string it is given.
        if not (isinstance(run, str) and step.get("shell", "") in ("powershell", "pwsh")
                and (has_risky_context(run) or re.search(r'\$\{\{[^}]*\binputs\.', run))):
            continue
        for pattern, description in POWERSHELL_PATTERNS:
            if re.search(pattern, run, re.IGNORECASE):
                issues.append(RULE.issue(
                    f"Job '{job_name}' contains PowerShell injection vulnerability: {description}",
                    job=job_name, step=step.get("name", "unnamed"),
                    evidence={"job": job_name, "step": step.get("name", "unnamed"), "pattern": description},
                ))
                break
    return issues


@RULE.check
def check(workflow):
    return github_script_injection(workflow) + powershell_injection(workflow)


@RULE.action_check
def check_composite(action_yml, action_ref):
    return check_composite_steps(github_script_injection, action_yml, action_ref)


@RULE.line_finder
def find_line(issue, content):
    job = issue.get("job", "")
    if issue["evidence"].get("pattern") in POWERSHELL_DESCRIPTIONS:
        return find_line_number(content, "run:", job)
    return find_line_number(content, "actions/github-script", job) or find_line_number(content, "script:", job)
