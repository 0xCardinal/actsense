"""Docker actions whose Dockerfile installs Python packages without exact versions.

The image is rebuilt when the action runs, so each run can install different
package versions.
"""
import re

from rules.github_actions.helpers.actions import action_runs
from rules.github_actions.helpers.packages import pip_unpinned_packages
from rules.registry import Rule

RULE = Rule(
    id="unpinned_dockerfile_dependencies",
    severity="high",
    category="Supply Chain Security",
)


def dockerfile_action(action_yml) -> bool:
    """Whether the action builds its image from a Dockerfile in the repository."""
    runs = action_runs(action_yml)
    image = runs.get("image", "")
    return runs.get("using") == "docker" and isinstance(image, str) and bool(image) and not image.startswith("docker://")


@RULE.action_check
def check(action_yml, action_ref, dockerfile_content=None):
    if not dockerfile_action(action_yml):
        return []
    # RUN lines, with continuations joined.
    if not pip_unpinned_packages(re.sub(r'\\\n', ' ', dockerfile_content or "")):
        return []
    return [RULE.issue(
        "Docker action Dockerfile installs Python packages without version pinning. Unpinned packages can introduce security vulnerabilities.",
        action=action_ref,
        evidence={"action": action_ref},
    )]
