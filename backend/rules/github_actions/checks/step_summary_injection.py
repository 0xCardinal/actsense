"""Untrusted input written to $GITHUB_STEP_SUMMARY.

The job summary is rendered as GitHub-flavoured Markdown on the run page.
Text an outsider controls can add links, images that call out to their
server when viewed, or fake "approved" banners to the page maintainers trust.
"""
from rules.github_actions.helpers.actions import check_composite_steps
from rules.github_actions.helpers.injection import env_file_writes
from rules.common.lines import find_line_in_job
from rules.registry import Rule

RULE = Rule(
    id="step_summary_injection",
    severity="low",
    category="Workflow Security",
)


@RULE.check
def check(workflow):
    issues = []
    for job_name, step, sink in env_file_writes(workflow):
        if sink != "GITHUB_STEP_SUMMARY":
            continue
        step_name = step.get("name", "unnamed")
        issues.append(RULE.issue(
            f"Job '{job_name}' writes user-controllable input to $GITHUB_STEP_SUMMARY (step: '{step_name}'). It is rendered as "
            "Markdown on the run page, where it can add misleading content, links and tracking images.",
            job=job_name, step=step_name,
            evidence={"job": job_name, "step": step_name, "sink": sink},
            recommendation="Put untrusted text in the summary inside a fenced code block, or escape Markdown and HTML first.",
        ))
    return issues


@RULE.action_check
def check_composite(action_yml, action_ref):
    return check_composite_steps(check, action_yml, action_ref)


@RULE.line_finder
def find_line(issue, content):
    return find_line_in_job(content, issue.get("job"), "GITHUB_STEP_SUMMARY", "run:")
