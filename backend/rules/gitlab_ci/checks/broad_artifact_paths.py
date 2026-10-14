"""Artifacts that upload the whole workspace or every untracked file.

Everything in the build directory becomes downloadable, including generated
config, tokens written to disk and files that were never meant to ship.
"""
import re

from rules.gitlab_ci.helpers.pipeline import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="broad_artifact_paths",
    severity="high",
    category="Artifacts & Cache",
    locate=["artifacts", "paths"],
)

BROAD = re.compile(r'^(\.|\./|\*|\*\*|\*\*/\*|\$\{?CI_PROJECT_DIR\}?/?|\$\{?CI_BUILDS_DIR\}?/?)$')


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        artifacts = job.get("artifacts")
        if not isinstance(artifacts, dict):
            continue
        paths = artifacts.get("paths") if isinstance(artifacts.get("paths"), list) else []
        broad = [p for p in paths if isinstance(p, str) and BROAD.match(p.strip())]
        if artifacts.get("untracked") is True:
            broad.append("untracked: true")
        if broad:
            issues.append(RULE.issue(
                f"Job '{job_name}' uploads broad artifacts ({', '.join(broad)}).",
                job=job_name,
                evidence={"job": job_name, "paths": broad},
                recommendation="List only the files later jobs or users need (for example dist/app.tar.gz), use exclude: for anything sensitive, and set a short expire_in.",
            ))
    return issues
