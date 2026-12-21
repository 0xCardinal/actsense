"""Deploy and release jobs whose image is pinned by tag rather than digest.

Tags can be pushed again with different content. A job that holds deployment
credentials should run exactly the image that was reviewed.
"""
from rules.gitlab_ci.helpers.pipeline import deploys, iter_images, iter_jobs, split_image
from rules.gitlab_ci.helpers.pipeline import find_image_line
from rules.registry import Rule

RULE = Rule(
    id="image_without_digest",
    severity="high",
    category="Supply Chain",
    locate=["image"],
)

RELEASE_WORDS = ("deploy", "release", "publish")


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        if not (deploys(job) or any(w in job_name.lower() for w in RELEASE_WORDS)):
            continue
        for image, _, source in iter_images(job):
            _, tag, digest = split_image(image)
            if tag and tag != "latest" and not digest and not image.startswith("$"):
                issues.append(RULE.issue(
                    f"Job '{job_name}' deploys or releases using {source} '{image}', pinned by tag rather than digest.",
                    job=job_name,
                    evidence={"job": job_name, "image": image, "source": source},
                    recommendation="Reference the image by digest (image: name:tag@sha256:...) and update the digest through a reviewed change.",
                ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_image_line(content, issue.get("job"), issue["evidence"]["image"])
