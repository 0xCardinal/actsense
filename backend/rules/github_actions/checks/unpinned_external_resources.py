"""Composite actions that download files without verifying a checksum."""
from rules.github_actions.helpers.actions import composite_workflow
from rules.registry import Rule

RULE = Rule(
    id="unpinned_external_resources",
    severity="high",
    category="Supply Chain Security",
)


@RULE.action_check
def check(action_yml, action_ref):
    workflow = composite_workflow(action_yml)
    issues = []
    for step in workflow["jobs"]["composite"]["steps"] if workflow else []:
        run = step.get("run", "")
        if not isinstance(run, str):
            continue
        normalized = " ".join(run.lower().split())
        has_download = "wget " in normalized or "curl " in normalized
        has_checksum = any(marker in normalized for marker in ("sha256", "sha512", "md5", "checksum"))
        if has_download and "http" in normalized and not has_checksum:
            issues.append(RULE.issue(
                "Composite action downloads external resources without checksum verification. Downloaded resources can be tampered with.",
                action=action_ref,
                evidence={"action": action_ref},
            ))
    return issues
