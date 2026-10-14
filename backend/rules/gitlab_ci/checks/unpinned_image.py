"""Job and service images with no tag or the ``latest`` tag.

Each run can pull a different image, chosen by whoever pushes to that
repository, and the image runs before any of the job's script.
"""
from rules.gitlab_ci.helpers.pipeline import iter_images, iter_jobs, split_image
from rules.gitlab_ci.helpers.pipeline import find_image_line
from rules.registry import Rule

RULE = Rule(
    id="unpinned_image",
    severity="high",
    category="Supply Chain",
    locate=["image"],
)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    seen = set()
    for job_name, job in iter_jobs(pipeline):
        for image, _, source in iter_images(job):
            name, tag, digest = split_image(image)
            if digest or image.startswith("$") or (tag not in (None, "latest")) or (job_name, image) in seen:
                continue
            seen.add((job_name, image))
            issues.append(RULE.issue(
                f"Job '{job_name}' uses {source} '{image}' " + ("with the latest tag." if tag else "with no tag, which means latest."),
                job=job_name,
                evidence={"job": job_name, "image": image, "source": source},
                recommendation="Pin the image to a specific version and, for jobs with secrets or deploy access, to its digest (image@sha256:...).",
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_image_line(content, issue.get("job"), issue["evidence"]["image"])
