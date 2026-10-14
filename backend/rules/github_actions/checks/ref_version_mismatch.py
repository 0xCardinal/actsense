"""SHA-pinned actions whose version comment names a different commit.

A common convention is ``uses: owner/repo@<sha>  # v1.2.3``. If the comment's
tag resolves to a different commit than the pinned SHA, the comment is
misleading: the workflow is not running the version it claims to, which can
hide a downgrade or a swapped commit. Needs the GitHub API.
"""
import re

from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="ref_version_mismatch",
    severity="medium",
    category="Supply Chain Security",
)

# uses: owner/repo(/subpath)@<40-hex-sha>   # v1.2.3  (or  # 1.2.3)
PINNED_WITH_COMMENT = re.compile(
    r'uses:\s*["\']?([A-Za-z0-9._-]+/[A-Za-z0-9._/-]+)@([0-9a-fA-F]{40})["\']?\s*#\s*(v?\d[\w.\-]*)',
)


@RULE.check
async def check(content=None, client=None):
    if not content or not client:
        return []
    issues = []
    seen = set()
    for raw_line in content.splitlines():
        m = PINNED_WITH_COMMENT.search(raw_line)
        if not m:
            continue
        action_path, pinned_sha, comment_tag = m.group(1), m.group(2).lower(), m.group(3)
        owner, repo = action_path.split("/")[0], action_path.split("/")[1]
        key = (owner, repo, pinned_sha, comment_tag)
        if not repo or key in seen:
            continue
        seen.add(key)
        try:
            resolved = await client.resolve_tag_to_sha(owner, repo, comment_tag)
        except Exception:
            continue
        if resolved and resolved.lower() != pinned_sha:
            issues.append(RULE.issue(
                f"Action '{owner}/{repo}' is pinned to SHA {pinned_sha[:7]} but its comment claims '{comment_tag}', which resolves to a different commit ({resolved[:7]}). The version comment is misleading.",
                action=f"{owner}/{repo}@{pinned_sha}",
                evidence={"action": f"{owner}/{repo}", "pinned_sha": pinned_sha, "comment_tag": comment_tag, "tag_resolves_to": resolved},
                recommendation=f"Update the pinned SHA to match '{comment_tag}' ({resolved[:7]}), or correct the comment to reflect the commit actually in use.",
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_line_number(content, issue["evidence"]["action"])
