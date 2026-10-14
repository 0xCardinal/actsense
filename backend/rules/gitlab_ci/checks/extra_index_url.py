"""pip configured with ``--extra-index-url``.

pip picks the highest version across all indexes, so anyone who publishes a
package with your internal package's name to PyPI can get their code installed
(dependency confusion).
"""
from rules.gitlab_ci.helpers.pipeline import iter_jobs, job_script, job_variables
from rules.registry import Rule

RULE = Rule(
    id="extra_index_url",
    severity="high",
    category="Supply Chain",
    locate=["extra-index-url", "PIP_EXTRA_INDEX_URL"],
)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        in_script = any("--extra-index-url" in line for line in job_script(job))
        in_variables = "PIP_EXTRA_INDEX_URL" in job_variables(pipeline, job)
        if in_script or in_variables:
            issues.append(RULE.issue(
                f"Job '{job_name}' installs Python packages from more than one index (--extra-index-url).",
                job=job_name,
                evidence={"job": job_name},
                recommendation="Use a single index (--index-url) that proxies PyPI, such as a GitLab package registry or an internal mirror, and pin internal packages with hashes.",
            ))
    return issues
