"""pip installs of packages without an exact version.

Each run can install a different, possibly compromised, release, and its
setup code runs with the job's variables and tokens.
"""
from rules.common.packages import pip_unpinned_packages
from rules.gitlab_ci.helpers.pipeline import iter_jobs, job_script
from rules.registry import Rule

RULE = Rule(
    id="unpinned_python_packages",
    severity="high",
    category="Supply Chain",
    locate=["pip", "script"],
)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        packages = [p for line in job_script(job) for p in pip_unpinned_packages(line)]
        if packages:
            issues.append(RULE.issue(
                f"Job '{job_name}' installs Python packages without an exact version: {', '.join(packages)}.",
                job=job_name,
                evidence={"job": job_name, "packages": packages},
                recommendation="Pin exact versions (package==1.2.3), ideally from a lock or requirements file installed with --require-hashes.",
            ))
    return issues
