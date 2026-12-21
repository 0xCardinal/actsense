"""Actions on an older release than the latest one, or on an old commit.

A tag is behind when the latest release is newer at the tag's own precision
(``v4`` tracks every 4.x, so only a newer major counts). A commit SHA is
reported when it is more than a year older than the latest tag. Needs the
GitHub API; actions in repositories confirmed missing are left to
missing_action_repository.
"""
import re
from datetime import datetime, timezone
from typing import Optional

from rules.github_actions.helpers.actions import action_display_name, collect_action_refs
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="older_action_version",
    severity="medium",
    category="Action Pinning & Immutability",
)


def _parse_version(version: str) -> Optional[tuple]:
    """(major, minor, patch) of a version string such as v1.2 or 3."""
    match = re.match(r'^(\d+)\.?(\d*)?\.?(\d*)?', version[1:] if version.startswith("v") else version)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)) if match.group(2) else 0, int(match.group(3)) if match.group(3) else 0)


def _days_between(older: str, newer: str) -> Optional[int]:
    try:
        return (datetime.fromisoformat(newer.replace('Z', '+00:00')) - datetime.fromisoformat(older.replace('Z', '+00:00'))).days
    except Exception:
        return None


def _sha_issue(action_ref, ref, commit_date, days_old, compared_to):
    return RULE.issue(
        f"Action '{action_ref}' uses commit SHA '{ref[:7]}...' which is {days_old} days {compared_to}. Consider upgrading to a newer version for security fixes and improvements.",
        action=action_ref,
        version=ref,
        commit_date=commit_date,
        days_old=days_old,
        evidence={
            "action_reference": action_ref,
            "reference_type": "commit_sha",
            "reference_value": ref,
            "commit_date": commit_date,
            "days_old": days_old,
        },
    )


async def _sha_issues(client, owner, repo, action_ref, ref):
    commit_date = await client.get_commit_date(owner, repo, ref)
    if not commit_date:
        return []
    latest_tag_commit_date = await client.get_latest_tag_commit_date(owner, repo)
    if latest_tag_commit_date:
        days_old = _days_between(commit_date, latest_tag_commit_date)
        if days_old and days_old > 365:
            return [_sha_issue(action_ref, ref, commit_date, days_old, "older than the latest tag")]
        return []
    # No tags to compare with: flag commits older than a year from now.
    try:
        days_old = (datetime.now(timezone.utc) - datetime.fromisoformat(commit_date.replace('Z', '+00:00'))).days
    except Exception:
        return []
    return [_sha_issue(action_ref, ref, commit_date, days_old, "old")] if days_old > 365 else []


async def _tag_issues(client, owner, repo, action_ref, ref, current):
    latest_tag = await client.get_latest_tag(owner, repo)
    latest = _parse_version(latest_tag) if latest_tag else None
    if not latest:
        return []
    precision = len(re.findall(r'\d+', ref.lstrip("v").split("-")[0])[:3]) or 1
    if current[:precision] >= latest[:precision]:
        return []
    return [RULE.issue(
        f"Action '{action_ref}' uses version '{ref}', but the latest version is '{latest_tag}'. Consider upgrading for security fixes and improvements.",
        action=action_ref,
        version=ref,
        latest_version=latest_tag,
        evidence={"action_reference": action_ref, "reference_type": "version_tag", "current_version": ref, "latest_version": latest_tag},
    )]


@RULE.check
async def check(workflow, client=None):
    if not client:
        return []
    issues = []
    repo_exists = {}
    for action_ref in collect_action_refs(workflow):
        ref = action_ref.split("@")[-1]
        owner, repo, _, _ = client.parse_action_reference(action_ref)
        if not owner or not repo:
            continue

        key = f"{owner}/{repo}"
        if key not in repo_exists and callable(getattr(client, "get_repository_info", None)):
            try:
                repo_exists[key] = await client.get_repository_info(owner, repo) is not None
            except Exception:
                pass  # Do not guess repository existence on API errors.
        if repo_exists.get(key) is False:
            continue

        try:
            if len(ref) >= 7 and re.match(r'^[a-f0-9]+$', ref):
                issues.extend(await _sha_issues(client, owner, repo, action_ref, ref))
            elif _parse_version(ref):
                issues.extend(await _tag_issues(client, owner, repo, action_ref, ref, _parse_version(ref)))
        except Exception:
            pass  # Could not fetch release data; nothing to compare against.
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_line_number(content, action_display_name(issue["action"]))
