"""actions/checkout with ``fetch-depth: 0``.

Full history enlarges what a compromised step or leaked workspace exposes.
"""
from rules.github_actions.helpers.workflow import iter_steps
from rules.registry import Rule

RULE = Rule(
    id="checkout_full_history",
    severity="low",
    category="Workflow Security",
    locate=["actions/checkout"],
)


@RULE.check
def check(workflow):
    issues = []
    for job_name, step in iter_steps(workflow):
        if "actions/checkout" not in str(step.get("uses", "")):
            continue
        with_params = step.get("with") if isinstance(step.get("with"), dict) else {}
        fetch_depth = with_params.get("fetch-depth")
        if fetch_depth == 0 or (isinstance(fetch_depth, str) and fetch_depth.strip() == "0"):
            issues.append(RULE.issue(
                f"Job '{job_name}' fetches full git history (fetch-depth: 0). This enlarges what a compromised step or leaked workspace exposes; prefer a shallow clone unless history is required.",
                job=job_name,
                evidence={"job": job_name, "fetch_depth": 0},
            ))
    return issues
