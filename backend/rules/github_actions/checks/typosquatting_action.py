"""Action names that imitate popular or official actions.

Anchored on the owner: ``someorg/deploy-action/sub`` is not a typo of
``actions/*``. Owners that impersonate GitHub's own orgs are.
"""
import re

from rules.github_actions.helpers.workflow import iter_steps
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="typosquatting_action",
    severity="high",
    category="Supply Chain Security",
)

KNOWN_TYPOS = {
    "actions/checkout": ["action/checkout", "actions/check-out", "actions/checkout-action"],
    "actions/setup-node": ["action/setup-node", "actions/setupnode", "actions/setup-node-action"],
    "actions/setup-python": ["action/setup-python", "actions/setuppython", "actions/setup-python-action"],
    "actions/upload-artifact": ["action/upload-artifact", "actions/uploadartifact", "actions/upload-artifact-action"],
    "actions/download-artifact": ["action/download-artifact", "actions/downloadartifact", "actions/download-artifact-action"],
}
SUSPICIOUS_PATTERNS = [
    (r'^action/[^/]+', 'Uses "action" instead of "actions" (singular)'),
    (r'^(actions?-?(official|github|org|team)|github-?actions?|actons|acitons|actiions)/', 'Owner name imitates the official "actions" organization'),
]


@RULE.check
def check(workflow):
    issues = []
    for job_name, step in iter_steps(workflow):
        uses = step.get("uses", "")
        if not uses or "@" not in uses:
            continue
        action_name = uses.split("@")[0]
        step_name = step.get("name", "unnamed")

        popular = next((p for p, typos in KNOWN_TYPOS.items() if action_name.lower() in [t.lower() for t in typos]), None)
        if popular:
            issues.append(RULE.issue(
                f"Job '{job_name}' uses action '{uses}' which appears similar to popular action '{popular}'. This might be a typosquatting attempt.",
                job=job_name, step=step_name, action=uses, similar_to=popular,
                evidence={"job": job_name, "step": step_name, "action": uses, "similar_to": popular},
            ))

        owner = action_name.split("/")[0] if "/" in action_name else ""
        description = next((d for pattern, d in SUSPICIOUS_PATTERNS if re.search(pattern, action_name, re.IGNORECASE)), None)
        if description and owner.lower() not in ["actions", "github"]:
            issues.append(RULE.issue(
                f"Job '{job_name}' uses action '{uses}' with suspicious pattern: {description}. This might be a typosquatting attempt.",
                job=job_name, step=step_name, action=uses,
                evidence={"job": job_name, "step": step_name, "action": uses, "pattern": description},
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_line_number(content, issue.get("action", ""), issue.get("job", ""))
