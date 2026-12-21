"""Included or triggered projects whose ref comes from a variable or input.

Whoever controls the variable chooses which code the pipeline runs.
"""
from rules.gitlab_ci.helpers.pipeline import iter_includes, iter_jobs
from rules.common.lines import find_line_in_block
from rules.gitlab_ci.helpers.pipeline import find_include_line
from rules.registry import Rule

RULE = Rule(
    id="variable_include_ref",
    severity="high",
    category="Workflow & Triggers",
    locate=["ref:", "branch:"],
)


def _is_dynamic(ref) -> bool:
    return isinstance(ref, str) and ("$" in ref)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for include in iter_includes(pipeline):
        if include.get("project") and _is_dynamic(include.get("ref")):
            issues.append(RULE.issue(
                f"include of project '{include['project']}' takes its ref from '{include['ref']}'.",
                evidence={"project": include["project"], "ref": include["ref"]},
                recommendation="Pin the include to a full commit SHA. If callers must choose a version, offer a fixed list with input options: and map each to a SHA.",
            ))
    for job_name, job in iter_jobs(pipeline):
        trigger = job.get("trigger")
        if isinstance(trigger, dict) and trigger.get("project") and _is_dynamic(trigger.get("branch")):
            issues.append(RULE.issue(
                f"Job '{job_name}' triggers project '{trigger['project']}' on a branch taken from '{trigger['branch']}'.",
                job=job_name,
                evidence={"job": job_name, "project": trigger["project"], "branch": trigger["branch"]},
                recommendation="Trigger a fixed, protected branch, and validate any user-supplied value against an allowlist first.",
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    evidence = issue["evidence"]
    if "branch" in evidence:
        return find_line_in_block(content, issue["job"], "branch")
    return find_include_line(content, evidence["project"], evidence["ref"])
