"""CI/CD components included at ``~latest`` or a branch.

The component's code changes whenever its project publishes a release or
pushes to that branch, and it runs with this pipeline's variables and tokens.
"""
import re

from rules.gitlab_ci.helpers.pipeline import is_full_sha, iter_includes
from rules.registry import Rule

RULE = Rule(
    id="unpinned_component",
    severity="high",
    category="Supply Chain",
    locate=["component:"],
)

RELEASE = re.compile(r"^\d+\.\d+\.\d+([-+].*)?$")


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for include in iter_includes(pipeline):
        component = include.get("component")
        if not isinstance(component, str):
            continue
        version = component.rsplit("@", 1)[1] if "@" in component else ""
        if is_full_sha(version) or RELEASE.match(version):
            continue
        issues.append(RULE.issue(
            f"Component '{component}' is not pinned to a release or commit SHA" + (f" ('{version}' moves)." if version else "."),
            component=component,
            evidence={"component": component, "version": version},
            recommendation="Pin the component to a full release version (@1.2.3) or a commit SHA, and review each upgrade.",
        ))
    return issues
