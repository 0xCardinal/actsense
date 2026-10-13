"""Docker actions whose image is a registry tag rather than a digest.

A tag can be repointed to a different image after the action is pinned, so
even a SHA-pinned action runs whatever the tag currently names. No tag at all
means ``:latest``.
"""
from rules.github_actions.helpers.actions import action_runs
from rules.registry import Rule

RULE = Rule(
    id="unpinnable_docker_image",
    severity="high",
    category="Action Pinning & Immutability",
)


@RULE.action_check
def check(action_yml, action_ref):
    runs = action_runs(action_yml)
    image = runs.get("image", "")
    if runs.get("using") != "docker" or not isinstance(image, str) or not image.startswith("docker://"):
        return []
    ref = image[len("docker://"):]
    if "@sha256:" in ref:
        return []
    last_segment = ref.rsplit("/", 1)[-1]
    tag = last_segment.split(":", 1)[1] if ":" in last_segment else "latest"
    return [RULE.issue(
        f"Docker action uses mutable tag '{tag}' instead of immutable digest. Tags can be moved or overwritten, creating a security risk.",
        action=action_ref,
        image=image,
        evidence={"action": action_ref, "image": image, "tag": tag},
    )]
