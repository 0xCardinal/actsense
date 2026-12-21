"""Consuming artifacts from untrusted runs.

Downloading artifacts in a workflow triggered by ``workflow_run`` or
``pull_request_target`` can pull attacker-controlled content produced by an
untrusted (for example, fork) run, which the privileged workflow then trusts.
"""
from rules.github_actions.helpers.workflow import iter_steps, on_events
from rules.registry import Rule

RULE = Rule(
    id="artifact_poisoning",
    severity="medium",
    category="Advanced Threats",
    locate=["download-artifact"],
)


@RULE.check
def check(workflow):
    issues = []
    dangerous = set(on_events(workflow)) & {"pull_request_target", "workflow_run"}
    if not dangerous:
        return issues

    for job_name, step in iter_steps(workflow):
        uses = str(step.get("uses", "")).lower()
        # actions/download-artifact or common third-party download actions.
        if "download-artifact" in uses:
            issues.append(RULE.issue(
                f"Job '{job_name}' downloads an artifact in a workflow triggered by {', '.join(sorted(dangerous))} (step: '{step.get('name', 'unnamed')}'). The artifact may have been produced by an untrusted run and should not be trusted without validation.",
                job=job_name,
                step=step.get("name", "unnamed"),
                evidence={
                    "job": job_name,
                    "step": step.get("name", "unnamed"),
                    "trigger": sorted(dangerous),
                    "action": step.get("uses", ""),
                },
                recommendation="Treat artifacts from untrusted runs as untrusted input: validate names and contents, avoid executing downloaded files, and prefer not consuming fork artifacts in privileged workflows.",
            ))
    return issues
