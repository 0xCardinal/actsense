"""npm installs of packages without an exact version.

Each run can install a different, possibly compromised, release, and npm runs
package install scripts with the job's variables and tokens.
"""
from rules.common.packages import npm_unpinned_packages
from rules.gitlab_ci.helpers.pipeline import iter_jobs, job_script
from rules.registry import Rule

RULE = Rule(
    id="unpinned_npm_packages",
    severity="high",
    category="Supply Chain",
    locate=["npm i", "script"],
)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        packages = [p for line in job_script(job) for p in npm_unpinned_packages(line)]
        if packages:
            issues.append(RULE.issue(
                f"Job '{job_name}' installs npm packages without an exact version: {', '.join(packages)}.",
                job=job_name,
                evidence={"job": job_name, "packages": packages},
                recommendation="Commit a package-lock.json and install with npm ci. For one-off tools, pin the exact version (npm install tool@1.2.3).",
            ))
    return issues
