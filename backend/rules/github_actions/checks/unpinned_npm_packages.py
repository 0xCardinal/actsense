"""npm installs of packages without an exact version, in run steps and composite actions.

Each run can install a different (possibly compromised) release. Local paths,
tarballs and URLs are not reported.
"""
from rules.github_actions.helpers.actions import composite_workflow
from rules.github_actions.helpers.packages import npm_unpinned_packages
from rules.github_actions.helpers.workflow import iter_run_steps
from rules.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="unpinned_npm_packages",
    severity="high",
    category="Supply Chain Security",
)


@RULE.check
def check(workflow):
    issues = []
    for job_name, step, run in iter_run_steps(workflow):
        packages = npm_unpinned_packages(run)
        if packages:
            step_name = step.get("name", "unnamed")
            issues.append(RULE.issue(
                f"Job '{job_name}' installs NPM packages without version locking in step '{step_name}'. Unpinned packages can introduce supply-chain vulnerabilities.",
                job=job_name, step=step_name,
                evidence={"job": job_name, "step": step_name, "packages": packages},
            ))
    return issues


@RULE.action_check
def check_composite(action_yml, action_ref):
    workflow = composite_workflow(action_yml)
    issues = []
    for step in workflow["jobs"]["composite"]["steps"] if workflow else []:
        run = step.get("run", "")
        packages = npm_unpinned_packages(run) if isinstance(run, str) else []
        if packages:
            issues.append(RULE.issue(
                "Composite action installs NPM packages without version locking. Unpinned packages can introduce security vulnerabilities.",
                action=action_ref,
                evidence={"action": action_ref, "packages": packages},
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    job, step = issue.get("job", ""), issue.get("step")
    for term in ("npm install", "npm i"):
        line = find_line_number(content, term, job) or (step and find_line_number(content, term, step))
        if line:
            return line
    return find_line_number(content, "npm install")
