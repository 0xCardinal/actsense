"""``include: project`` without a commit SHA.

Without ``ref`` the include follows the other project's default branch; a
branch or tag can be moved. Either way, whoever can push to that project
changes what runs in this pipeline.
"""
import re

from rules.gitlab_ci.helpers.pipeline import is_full_sha, iter_includes
from rules.gitlab_ci.helpers.pipeline import find_include_line
from rules.registry import Rule

RULE = Rule(
    id="unpinned_project_include",
    severity="high",
    severities=("medium",),
    category="Supply Chain",
    locate=["project:"],
)

TAG_LIKE = re.compile(r"^v?\d+(\.\d+)*([-+].*)?$")


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for include in iter_includes(pipeline):
        project, ref = include.get("project"), include.get("ref")
        if not isinstance(project, str) or is_full_sha(ref) or (isinstance(ref, str) and re.fullmatch(r"[0-9a-f]{7,39}", ref)) or (isinstance(ref, str) and "$" in ref):
            continue  # short SHAs and variable refs have their own rules
        tag = isinstance(ref, str) and bool(TAG_LIKE.match(ref))
        issues.append(RULE.issue(
            f"include of project '{project}' " + (f"uses tag '{ref}', which can be moved." if tag else f"follows {'branch ' + repr(ref) if ref else 'the default branch'}."),
            severity="medium" if tag else "high",
            project=project,
            evidence={"project": project, "ref": ref, "file": include.get("file")},
            recommendation="Pin ref: to the full 40-character commit SHA you reviewed, and update it deliberately.",
        ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_include_line(content, issue["evidence"]["project"], issue["evidence"]["ref"])
