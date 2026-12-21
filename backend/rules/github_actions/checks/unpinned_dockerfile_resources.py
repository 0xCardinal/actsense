"""Docker actions whose Dockerfile downloads files without verifying a checksum."""
import re

from rules.github_actions.checks.unpinned_dockerfile_dependencies import dockerfile_action
from rules.registry import Rule

RULE = Rule(
    id="unpinned_dockerfile_resources",
    severity="high",
    category="Supply Chain Security",
)


@RULE.action_check
def check(action_yml, action_ref, dockerfile_content=None):
    content = dockerfile_content or ""
    if not dockerfile_action(action_yml):
        return []
    if not re.search(r'(wget|curl)\s+.*http', content, re.IGNORECASE) or re.search(r'(sha256|sha512|md5|checksum)', content, re.IGNORECASE):
        return []
    return [RULE.issue(
        "Docker action Dockerfile downloads external resources without checksum verification. Downloaded resources can be tampered with.",
        action=action_ref,
        evidence={"action": action_ref},
    )]
