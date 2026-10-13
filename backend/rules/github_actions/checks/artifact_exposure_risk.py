"""Artifact uploads that can carry the workspace, .git/config or secrets.

Critical when the job's checkout persists its token, the upload includes
hidden files and the path is the whole workspace: the token in .git/config
ships with the artifact. Uploads without ``retention-days`` are reported as low.
"""
import re

from rules.github_actions.helpers.workflow import is_truthy, iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="artifact_exposure_risk",
    severity="high",
    severities=("critical", "low"),
    category="Advanced Threats",
    locate=["upload-artifact", "download-artifact"],
)

# Patterns that are too broad or likely to include .git / secrets.
BROAD_PATHS = [
    (r'^\.?/?$', 'Current directory (.)'),
    (r'^\.$', 'Current directory (.)'),
    (r'^\./$', 'Current directory (./)'),
    (r'^\*\*$', 'Double wildcard (**)'),
    (r'^\*$', 'Single wildcard (*)'),
    (r'^\*\*/\*$', 'Recursive wildcard (**/*)'),
    (r'\${{\s*github\.workspace\s*}}', 'Entire GitHub workspace (${{ github.workspace }})'),
    (r'\.\./', 'Path traversal (../)'),
    (r'~', 'Home directory (~)'),
]
WORKSPACE = re.compile(r'\${{\s*github\.workspace\s*}}')


def _checkout_persists_credentials(steps) -> bool:
    for step in steps:
        if "actions/checkout" in str(step.get("uses", "")).lower():
            persist = (step.get("with", {}) or {}).get("persist-credentials")
            # Default is True when not set.
            if persist is None or str(persist).lower() != "false":
                return True
    return False


def _includes_hidden_files(uses: str, with_params) -> bool:
    # upload-artifact v4.4+ excludes dotfiles (and so .git/config) unless
    # include-hidden-files is set; v3 and older include them.
    ref = uses.split("@", 1)[1] if "@" in uses else ""
    major = re.match(r'^v?(\d+)', ref)
    return is_truthy(with_params.get("include-hidden-files")) or (major is not None and int(major.group(1)) < 4)


@RULE.check
def check(workflow):
    issues = []
    for job_name, job in iter_jobs(workflow):
        steps = [st for st in job.get("steps", []) or [] if isinstance(st, dict)]
        persists = _checkout_persists_credentials(steps)
        for idx, step in enumerate(steps):
            uses = str(step.get("uses", "")).lower()
            if "upload-artifact" not in uses:
                continue
            with_params = step.get("with", {}) or {}
            step_name = step.get("name", f"step_{idx}")

            if "path" in with_params:
                path = str(with_params["path"]).strip()
                matched = next((d for pattern, d in BROAD_PATHS if re.search(pattern, path)), None)
                if matched:
                    leaks_token = persists and _includes_hidden_files(uses, with_params)
                    message = f"Job '{job_name}' uploads artifacts with a broad path pattern: {matched}."
                    if leaks_token:
                        message += (
                            " This job also uses actions/checkout with persisted credentials, "
                            "so `.git/config` may contain a credentialed URL with `GITHUB_TOKEN`, "
                            "and uploading the workspace can expose that token via artifacts."
                        )
                    issues.append(RULE.issue(
                        message,
                        severity="critical" if leaks_token and (path in (".", "./") or WORKSPACE.search(path)) else "high",
                        job=job_name,
                        step=step_name,
                        evidence={
                            "job": job_name,
                            "step": step_name,
                            "path": path,
                            "pattern": matched,
                            "checkout_persists_credentials": persists,
                            "risk_description": (
                                "This path pattern may unintentionally include sensitive internal repositories, "
                                "credentials stored in .git/config, build logs, or other confidential files."
                            ),
                        },
                        recommendation=(
                            "Use explicit artifact paths instead of broad globs or workspace uploads. "
                            "Exclude .git/, node_modules/, and other sensitive directories. "
                            "Set actions/checkout to persist-credentials: false when possible. "
                            f"For more mitigation steps, visit: {RULE.docs_url}"
                        ),
                    ))

            if "retention-days" not in with_params:
                issues.append(RULE.issue(
                    f"Job '{job_name}' uploads artifacts without an explicit `retention-days` value. "
                    "Artifacts will use the repository default retention, which may be longer than necessary "
                    "for potentially sensitive data.",
                    severity="low",
                    job=job_name,
                    step=step_name,
                    evidence={
                        "job": job_name,
                        "step": step_name,
                        "risk_description": (
                            "Missing retention-days configuration increases the exposure window for any sensitive "
                            "data that may be included in artifacts."
                        ),
                    },
                    recommendation=f"Set retention-days to the minimal necessary value. For mitigation steps, visit: {RULE.docs_url}",
                ))
    return issues
