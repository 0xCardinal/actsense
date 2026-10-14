"""Images pulled with ``if-not-present`` or ``never``.

The runner then reuses whatever image of that name is already on the host,
which an earlier job on a shared runner may have planted.
"""
from rules.gitlab_ci.helpers.pipeline import iter_images, iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="image_pull_policy_if_not_present",
    severity="high",
    category="Runners & Isolation",
    locate=["pull_policy"],
)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        for image, settings, source in iter_images(job):
            policy = settings.get("pull_policy")
            policies = policy if isinstance(policy, list) else [policy]
            weak = [p for p in policies if p in ("if-not-present", "never")]
            if weak:
                issues.append(RULE.issue(
                    f"Job '{job_name}' runs {source} '{image}' with pull_policy {weak[0]}, so a cached copy on the runner may be used.",
                    job=job_name,
                    evidence={"job": job_name, "image": image, "pull_policy": policies},
                    recommendation="Use pull_policy: always on shared runners, and pin the image by digest so a cached image can only be used when it is the exact one expected.",
                ))
    return issues
