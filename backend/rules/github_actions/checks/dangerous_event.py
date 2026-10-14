"""pull_request_target and workflow_run triggers.

Both run with privileges for events an outsider can cause. Not reported for an
event when insecure_pull_request_target already reports the exploitable
checkout under it.
"""
from rules.github_actions.checks import insecure_pull_request_target
from rules.github_actions.helpers.workflow import on_events
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="dangerous_event",
    severity="high",
    severities=("medium",),
    category="Workflow Security",
)


@RULE.check
def check(workflow):
    events = on_events(workflow)
    covered = {i["event"] for i in insecure_pull_request_target.check(workflow)}
    issues = []
    if "pull_request_target" in events and "pull_request_target" not in covered:
        issues.append(RULE.issue(
            "Workflow uses the pull_request_target event, which runs with the base repository's secrets and a write-scoped token for pull requests from forks. It is safe only as long as no step checks out or executes the PR's code.",
            event="pull_request_target",
            evidence={"event": "pull_request_target"},
        ))
    if "workflow_run" in events and "workflow_run" not in covered:
        issues.append(RULE.issue(
            "Workflow uses the workflow_run event, which runs privileged after a (possibly fork-triggered) workflow. Artifacts and outputs from the triggering run must be treated as untrusted.",
            severity="medium",
            event="workflow_run",
            evidence={"event": "workflow_run"},
        ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_line_number(content, issue["event"])
