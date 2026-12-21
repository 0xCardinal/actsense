"""The same project or component included at different versions.

Reviewers see one version while another also runs, and the pipeline's
behaviour depends on which include defines a job last.
"""
from rules.gitlab_ci.helpers.pipeline import iter_includes
from rules.gitlab_ci.helpers.pipeline import find_include_line
from rules.registry import Rule

RULE = Rule(
    id="inconsistent_include_versions",
    severity="low",
    category="Supply Chain",
    locate=["include"],
)


@RULE.pipeline_check
def check(pipeline):
    versions = {}
    for include in iter_includes(pipeline):
        if isinstance(include.get("project"), str):
            versions.setdefault(include["project"], set()).add(str(include.get("ref") or "(default branch)"))
        elif isinstance(include.get("component"), str) and "@" in include["component"]:
            name, version = include["component"].rsplit("@", 1)
            versions.setdefault(name, set()).add(version)
    return [
        RULE.issue(
            f"'{source}' is included at {len(found)} different versions: {', '.join(sorted(found))}.",
            source=source,
            evidence={"source": source, "versions": sorted(found)},
            recommendation="Include each project or component at a single pinned version.",
        )
        for source, found in sorted(versions.items()) if len(found) > 1
    ]


@RULE.line_finder
def find_line(issue, content):
    return find_include_line(content, issue["source"])
