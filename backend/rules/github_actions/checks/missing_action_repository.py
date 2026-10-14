"""Actions and reusable workflows whose repository does not exist or is not accessible.

The workflow will fail at runtime, and a deleted owner or repository name can
be re-registered by someone else. Only a confirmed missing repository is
reported; API errors are not. Needs the GitHub API.
"""
from rules.github_actions.helpers.workflow import iter_jobs
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="missing_action_repository",
    severity="critical",
    category="Supply Chain Security",
)


def _owner_repo(uses):
    """owner and repository of a remote ``uses`` value, or None for local, Docker and URL references."""
    if not uses or not isinstance(uses, str) or uses.startswith(("./", "docker://", "http://", "https://")):
        return None
    action_part = uses.split("@")[0].strip()
    if "/" not in action_part:
        return None
    owner, repo_path = (part.strip() for part in action_part.split("/", 1))
    repo = repo_path.split("/")[0].strip()
    return (owner, repo) if owner and repo else None


@RULE.check
async def check(workflow, client=None):
    if not client:
        return []
    issues = []
    exists = {}  # owner/repo -> bool

    async def check_uses(uses, job_name, step_name=""):
        owner_repo = _owner_repo(uses)
        if not owner_repo:
            return
        repo_key = "/".join(owner_repo)
        if repo_key not in exists:
            try:
                exists[repo_key] = await client.get_repository_info(*owner_repo) is not None
            except Exception:
                return
        if exists[repo_key] is False:
            issues.append(RULE.issue(
                f"Job '{job_name}' references action '{uses}' from repository '{repo_key}' that does not exist or is not accessible. This will cause workflow failures at runtime.",
                job=job_name, step=step_name, action=uses,
                evidence={"job": job_name, "step": step_name, "action": uses, "repository": repo_key, "exists": False},
                recommendation=f"Verify the action reference '{uses}' is correct. The repository '{repo_key}' may have been deleted, moved, made private, or the reference may contain a typo. Update the workflow to use a valid action reference.",
                see_docs=False,
            ))

    for job_name, job in iter_jobs(workflow):
        if "uses" in job:
            await check_uses(job["uses"], job_name)
        for step in job.get("steps", []) or []:
            if isinstance(step, dict):
                await check_uses(step.get("uses", ""), job_name, step.get("name", "unnamed"))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_line_number(content, issue.get("action", ""), issue.get("job", ""))
