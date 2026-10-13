"""JavaScript actions whose code downloads files without verifying them.

Only checked when the action's entry point source is available.
"""
import re

from rules.github_actions.helpers.actions import action_runs
from rules.registry import Rule

RULE = Rule(
    id="unpinned_javascript_resources",
    severity="high",
    category="Supply Chain Security",
)


@RULE.action_check
def check(action_yml, action_ref, action_content=None):
    if str(action_runs(action_yml).get("using", "")).lower() not in ("node12", "node16", "node20", "node24"):
        return []
    if not action_content or not re.search(r'(wget|curl|fetch|download).*http', action_content, re.IGNORECASE):
        return []
    if re.search(r'(sha256|sha512|md5|checksum|verify)', action_content, re.IGNORECASE):
        return []
    return [RULE.issue(
        "JavaScript action downloads external resources without checksum verification. Downloaded resources can be tampered with, creating supply chain risks.",
        action=action_ref,
        evidence={"action": action_ref},
    )]
