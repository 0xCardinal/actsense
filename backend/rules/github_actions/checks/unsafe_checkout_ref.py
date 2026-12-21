"""actions/checkout of a ref built from an expression.

A ref taken from event data may name code the workflow author did not intend
to run.
"""
from rules.github_actions.helpers.workflow import iter_steps
from rules.registry import Rule

RULE = Rule(
    id="unsafe_checkout_ref",
    severity="medium",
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
        ref = with_params.get("ref")
        if isinstance(ref, str) and "${{" in ref and not ref.startswith("refs/"):
            issues.append(RULE.issue(
                f"Job '{job_name}' uses checkout with potentially unsafe ref: {ref}. The ref may be manipulated if not properly validated.",
                job=job_name,
                ref=ref,
                evidence={"job": job_name, "ref": ref},
            ))
    return issues
