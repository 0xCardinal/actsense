"""actions/checkout leaving the GITHUB_TOKEN in .git/config.

``persist-credentials`` defaults to true. Explicit ``true`` is always reported;
the default is reported when the same job uploads artifacts, the path by which
the persisted token most often leaks (e.g. uploading the workspace).
"""
from rules.github_actions.helpers.workflow import is_truthy, iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="unsafe_checkout",
    severity="high",
    severities=("medium",),
    category="Workflow Security",
    locate=["actions/checkout"],
)


@RULE.check
def check(workflow):
    issues = []
    for job_name, job in iter_jobs(workflow):
        steps = [st for st in job.get("steps", []) or [] if isinstance(st, dict)]
        uploads_artifacts = any("upload-artifact" in str(st.get("uses", "")).lower() for st in steps)
        for step in steps:
            if "actions/checkout" not in str(step.get("uses", "")):
                continue
            with_params = step.get("with") if isinstance(step.get("with"), dict) else {}
            persist = with_params.get("persist-credentials")
            explicit_true = is_truthy(persist)
            if not (explicit_true or (persist is None and uploads_artifacts)):
                continue
            issues.append(RULE.issue(
                f"Job '{job_name}' uses checkout with persist-credentials=true. The GITHUB_TOKEN is written to .git/config, where every later step and any uploaded artifact containing .git can read it."
                if explicit_true else
                f"Job '{job_name}' checks out without persist-credentials: false (the default is true) and uploads artifacts. The GITHUB_TOKEN stored in .git/config can leak through the artifact.",
                severity="high" if explicit_true else "medium",
                job=job_name,
                step=step.get("name", "unnamed"),
                evidence={
                    "job": job_name,
                    "step": step.get("name", "unnamed"),
                    "parameter": "persist-credentials=true" if explicit_true else "persist-credentials not set (defaults to true)",
                },
            ))
    return issues
