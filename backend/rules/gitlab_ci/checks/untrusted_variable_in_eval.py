"""Attacker-controllable predefined variables evaluated as shell code.

Commit messages, branch names and merge request titles are chosen by whoever
pushes or opens the merge request. Expanding them in ``eval`` or ``sh -c``
re-parses the text as a command.
"""
import re

from rules.gitlab_ci.helpers.pipeline import iter_script_lines
from rules.registry import Rule

RULE = Rule(
    id="untrusted_variable_in_eval",
    severity="high",
    category="Workflow & Triggers",
    locate=["eval", "-c", "script"],
)

UNTRUSTED_VARIABLES = (
    "CI_COMMIT_MESSAGE", "CI_COMMIT_TITLE", "CI_COMMIT_DESCRIPTION", "CI_COMMIT_TAG_MESSAGE",
    "CI_COMMIT_REF_NAME", "CI_COMMIT_BRANCH", "CI_COMMIT_AUTHOR",
    "CI_MERGE_REQUEST_TITLE", "CI_MERGE_REQUEST_DESCRIPTION", "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME",
    "CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_NAME",
)
EVALUATING = re.compile(r'\beval\b|\b(ba|z)?sh\s+-c\b|\bpython3?\s+-c\b|\bnode\s+-e\b')
UNTRUSTED = re.compile(r'\$\{?(' + "|".join(UNTRUSTED_VARIABLES) + r')\b')


@RULE.pipeline_check
def check(pipeline):
    issues = []
    reported = set()
    for job_name, line in iter_script_lines(pipeline):
        names = UNTRUSTED.findall(line)
        if names and EVALUATING.search(line) and job_name not in reported:
            reported.add(job_name)
            issues.append(RULE.issue(
                f"Job '{job_name}' evaluates {', '.join(sorted(set(names)))} as shell code. Whoever writes the commit or merge request controls that text.",
                job=job_name,
                evidence={"job": job_name, "variables": sorted(set(names)), "command": line.strip()[:200]},
                recommendation="Never pass these variables to eval, sh -c or interpreters' -c/-e flags. Use them only as quoted data (\"$CI_COMMIT_REF_NAME\"), and validate them against an allowlist before using them in decisions.",
            ))
    return issues
