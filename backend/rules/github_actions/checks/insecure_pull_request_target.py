"""pull_request_target / workflow_run workflows that check out the untrusted head.

Both events run with the base repository's secrets and a read/write token.
They are only exploitable when the workflow then checks out and runs the
untrusted PR code: a bare ``actions/checkout`` under pull_request_target
checks out the *base* commit, which is safe.
"""
from rules.github_actions.helpers.workflow import iter_steps, on_events
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="insecure_pull_request_target",
    severity="high",
    severities=("critical",),
    category="Workflow Security",
)

# Expressions that make actions/checkout fetch the pull request's own code.
PR_HEAD_REF_MARKERS = (
    "pull_request.head",          # .sha / .ref / .repo.full_name
    "github.head_ref",
    "refs/pull/",                 # refs/pull/<n>/merge|head
    "pull_request.number",
    "github.event.number",
    "merge_commit_sha",
    "workflow_run.head_sha",
    "workflow_run.head_branch",
    "workflow_run.head_repository",
)


def checkout_targets_untrusted_code(with_params) -> bool:
    """True when a checkout step's ref/repository points at PR (fork) code."""
    for key in ("ref", "repository"):
        value = str(with_params.get(key, "") or "").lower()
        if any(marker in value for marker in PR_HEAD_REF_MARKERS):
            return True
    return False


@RULE.check
def check(workflow):
    issues = []
    events = on_events(workflow)
    for event in ("pull_request_target", "workflow_run"):
        if event not in events:
            continue
        for job_name, step in iter_steps(workflow):
            with_params = step.get("with") if isinstance(step.get("with"), dict) else {}
            if "actions/checkout" not in str(step.get("uses", "")) or not checkout_targets_untrusted_code(with_params):
                continue
            ref = with_params.get("ref") or with_params.get("repository")
            # pull_request_target always runs for fork PRs. For workflow_run the
            # checked-out head is only untrusted if the *triggering* workflow
            # accepts fork PRs, which cannot be seen from this file alone.
            if event == "pull_request_target":
                severity = "critical"
                message = f"Workflow triggered by pull_request_target checks out the pull request's code (ref: {ref}) in job '{job_name}'. Any later step that builds or runs it executes attacker-controlled code with access to secrets and a write-scoped token."
            else:
                severity = "high"
                message = f"Workflow triggered by workflow_run checks out the triggering run's head (ref: {ref}) in job '{job_name}'. If the triggering workflow runs on pull requests from forks, this executes untrusted code with this workflow's secrets and token."
            issues.append(RULE.issue(
                message,
                severity=severity,
                job=job_name,
                step=step.get("name", "unnamed"),
                event=event,
                evidence={"event": event, "job": job_name, "step": step.get("name", "unnamed"), "checkout_ref": str(ref)},
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return (find_line_number(content, "actions/checkout", issue.get("job", ""))
            or find_line_number(content, issue.get("event", "")))
