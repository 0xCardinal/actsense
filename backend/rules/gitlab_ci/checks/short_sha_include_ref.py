"""``include: project`` pinned to an abbreviated commit SHA.

A short SHA can become ambiguous, or match a branch or tag name, so it does
not guarantee which commit is included.
"""
import re

from rules.gitlab_ci.helpers.pipeline import iter_includes
from rules.gitlab_ci.helpers.pipeline import find_include_line
from rules.registry import Rule

RULE = Rule(
    id="short_sha_include_ref",
    severity="medium",
    category="Supply Chain",
    locate=["ref:"],
)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for include in iter_includes(pipeline):
        ref = include.get("ref")
        if include.get("project") and isinstance(ref, str) and re.fullmatch(r"[0-9a-f]{7,39}", ref):
            issues.append(RULE.issue(
                f"include of project '{include['project']}' is pinned to short SHA '{ref}'.",
                project=include["project"],
                evidence={"project": include["project"], "ref": ref},
                recommendation="Use the full 40-character commit SHA.",
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_include_line(content, issue["evidence"]["project"], issue["evidence"]["ref"])
