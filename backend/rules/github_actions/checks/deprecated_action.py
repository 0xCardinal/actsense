"""Retired action majors, archived action repositories and end-of-life Node runtimes.

Majors below the threshold are deprecated or have been shut off by GitHub:
artifact actions v1-v3 and cache v1-v2 stopped working in early 2025, and the
setup-* v1 majors run on removed Node runtimes. (A generic "any @v1 is
deprecated" guess is not made: v1 is the current major of many maintained
actions; staleness is reported by older_action_version.) Archived repositories
are detected through the GitHub API.
"""
import re
from typing import Optional

from rules.github_actions.helpers.actions import action_runs
from rules.github_actions.helpers.workflow import iter_steps
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="deprecated_action",
    severity="medium",
    category="Supply Chain Security",
)

# action -> (first supported major, replacement advice)
DEPRECATED_MAJORS = {
    "actions/upload-artifact": (4, "Upgrade to actions/upload-artifact@v4 or later; v1-v3 were shut down on GitHub.com in January 2025."),
    "actions/download-artifact": (4, "Upgrade to actions/download-artifact@v4 or later; v1-v3 were shut down on GitHub.com in January 2025."),
    "actions/cache": (3, "Upgrade to actions/cache@v4; v1 and v2 were shut down on GitHub.com in February 2025."),
    "actions/checkout": (2, "Upgrade to a supported actions/checkout major (v4 or later)."),
    "actions/setup-node": (2, "Use actions/setup-node@v4 or later"),
    "actions/setup-python": (2, "Use actions/setup-python@v5 or later"),
    "actions/setup-go": (2, "Use actions/setup-go@v5 or later"),
    "actions/setup-java": (2, "Use actions/setup-java@v4 or later"),
    "stefanzweifel/git-auto-commit-action": (4, "Use stefanzweifel/git-auto-commit-action@v4 or later"),
}


def deprecated_advice(uses: str) -> Optional[str]:
    if "@" not in uses:
        return None
    name, ref = uses.rsplit("@", 1)
    rule = DEPRECATED_MAJORS.get(name.lower())
    major = re.match(r'^v?(\d+)(\.|$)', ref)
    if rule and major and int(major.group(1)) < rule[0]:
        return rule[1]
    return None


def _owner_repo(uses: str):
    """owner and repository of ``owner/repo[/path]@ref``, or (None, None)."""
    parts = uses.split("@")[0].split("/", 1) if "/" in uses else []
    if len(parts) != 2:
        return None, None
    return parts[0], parts[1].split("/")[0]


@RULE.check
async def check(workflow, client=None):
    issues = []
    archived = {}  # owner/repo -> True, False, or None when it could not be fetched
    for job_name, step in iter_steps(workflow):
        uses = step.get("uses", "")
        if not isinstance(uses, str) or not uses or uses.startswith(("./", "docker://")):
            continue
        step_name = step.get("name", "unnamed")

        owner, repo = _owner_repo(uses)
        if client and owner and repo:
            repo_key = f"{owner}/{repo}"
            if repo_key not in archived:
                try:
                    repo_info = await client.get_repository_info(owner, repo)
                    archived[repo_key] = repo_info.get("archived", False) if repo_info else None
                except Exception:
                    archived[repo_key] = None
            if archived[repo_key] is True:
                issues.append(RULE.issue(
                    f"Job '{job_name}' uses action '{uses}' from archived repository '{repo_key}'. Archived repositories are no longer maintained and may have security vulnerabilities.",
                    job=job_name, step=step_name, action=uses,
                    evidence={"job": job_name, "step": step_name, "action": uses, "repository": repo_key, "archived": True},
                    recommendation=f"Replace '{uses}' with an actively maintained alternative. Archived repositories receive no security updates.",
                    see_docs=False,
                ))
                continue

        advice = deprecated_advice(uses)
        if advice:
            issues.append(RULE.issue(
                f"Job '{job_name}' uses deprecated action '{uses}'. This version is no longer supported and may have security vulnerabilities or stop working.",
                job=job_name, step=step_name, action=uses,
                evidence={"job": job_name, "step": step_name, "action": uses},
                recommendation=advice,
                see_docs=False,
            ))
    return issues


@RULE.action_check
def check_runtime(action_yml, action_ref):
    using = str(action_runs(action_yml).get("using", "")).lower()
    if using not in ("node12", "node16"):
        return []
    return [RULE.issue(
        f"Action '{action_ref}' runs on the deprecated {using} runtime. GitHub forces these actions onto a newer Node version, which can break them, and the old runtime no longer receives security fixes.",
        action=action_ref,
        evidence={"action": action_ref, "runtime": using},
        recommendation="Upgrade to a release of the action that targets node20 or node24.",
        see_docs=False,
    )]


@RULE.line_finder
def find_line(issue, content):
    return find_line_number(content, issue.get("action", ""), issue.get("job", ""))
