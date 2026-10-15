"""AI agents given an unrestricted shell or a write-scoped token.

An agent's tools are what a prompt injection gets to use. With an unrestricted
shell, approvals switched off or a token that can push, one injected
instruction becomes code execution or a commit to the repository.
"""
from rules.github_actions.helpers.ai import agent_line, is_agent_step, unrestricted_capabilities
from rules.github_actions.helpers.permissions import effective_permissions
from rules.github_actions.helpers.triggers import untrusted_events
from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="ai_agent_excessive_privileges",
    severity="medium",
    severities=("high",),
    category="AI & Agentic Workflows",
)

# Token scopes that let an agent change the repository or what it publishes.
DANGEROUS_SCOPES = ("contents", "actions", "workflows", "packages", "id-token", "deployments", "pull-requests")


def write_scopes(permissions):
    if permissions == "write-all":
        return ["write-all"]
    if isinstance(permissions, dict):
        return sorted(k for k, v in permissions.items() if v == "write" and k in DANGEROUS_SCOPES)
    return []


@RULE.check
def check(workflow):
    issues = []
    events = sorted(untrusted_events(workflow))
    for job_name, job in iter_jobs(workflow):
        scopes = write_scopes(effective_permissions(workflow, job))
        for step in job.get("steps", []) or []:
            if not isinstance(step, dict) or not is_agent_step(step):
                continue
            capabilities = unrestricted_capabilities(step) + [f"token: {s}" for s in scopes]
            if not capabilities:
                continue
            step_name = step.get("name", "unnamed")
            agent = str(step.get("uses") or "agent CLI")
            issues.append(RULE.issue(
                f"Job '{job_name}' gives {agent} {', '.join(capabilities)} (step: '{step_name}')"
                + (f" on {', '.join(events)} events, where outsiders write the text it reads." if events else "."),
                severity="high" if events else "medium",
                job=job_name,
                step=step_name,
                evidence={"job": job_name, "step": step_name, "agent": agent,
                          "capabilities": capabilities, "triggers": events},
                recommendation="Give agents the narrowest tool allow-list (specific commands, not Bash), keep approval prompts on, "
                               "and set job permissions to read-only; let a separate, non-agent job push or publish its result.",
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return agent_line(issue, content)
