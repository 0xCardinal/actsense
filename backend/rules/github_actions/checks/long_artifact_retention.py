"""Artifacts kept for more than 90 days.

Long retention keeps build outputs, and anything sensitive inside them,
downloadable for longer than most data retention policies allow.
"""
from rules.github_actions.helpers.workflow import iter_steps
from rules.registry import Rule

RULE = Rule(
    id="long_artifact_retention",
    severity="low",
    category="Best Practices",
    locate=["upload-artifact"],
)


@RULE.check
def check(workflow):
    issues = []
    for job_name, step in iter_steps(workflow):
        if "actions/upload-artifact" not in str(step.get("uses", "")):
            continue
        with_params = step.get("with") if isinstance(step.get("with"), dict) else {}
        retention_days = with_params.get("retention-days")
        try:
            retention_value = int(str(retention_days).strip())
        except (TypeError, ValueError):
            continue  # unset, or an expression resolved at runtime
        if retention_value > 90:
            issues.append(RULE.issue(
                f"Job '{job_name}' has artifact retention > 90 days ({retention_days} days). This may violate data retention policies.",
                job=job_name,
                **{"retention-days": retention_days},
                evidence={"job": job_name, "retention_days": retention_days},
            ))
    return issues
