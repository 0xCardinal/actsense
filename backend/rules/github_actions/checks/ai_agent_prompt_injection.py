"""AI agents that read text an outsider wrote.

A coding agent treats the issue, pull request or comment it is given as
instructions. When that text comes from an outside contributor, they can tell
the agent to run commands, leak its secrets or push code with its token
(prompt injection). Putting ``${{ github.event.* }}`` straight into the prompt
hands them the instructions verbatim.
"""
from rules.github_actions.helpers.ai import agent_line, allows_non_write_users, is_agent_step, prompt_texts
from rules.github_actions.helpers.injection import risky_contexts_in
from rules.github_actions.helpers.triggers import untrusted_events
from rules.github_actions.helpers.workflow import iter_steps
from rules.registry import Rule

RULE = Rule(
    id="ai_agent_prompt_injection",
    severity="high",
    severities=("critical", "medium"),
    category="AI & Agentic Workflows",
)


@RULE.check
def check(workflow):
    issues = []
    events = untrusted_events(workflow)
    for job_name, step in iter_steps(workflow):
        if not is_agent_step(step):
            continue
        step_name = step.get("name", "unnamed")
        agent = str(step.get("uses") or "agent CLI")
        contexts = sorted({c for text in prompt_texts(step) for c in risky_contexts_in(text)})
        if contexts:
            severity = "critical"
            message = (f"Job '{job_name}' puts attacker-controllable text ({', '.join(contexts)}) directly into the prompt of "
                       f"{agent} (step: '{step_name}'). Whoever writes that text can instruct the agent to run commands, "
                       "leak secrets or push changes with its token.")
        elif events:
            open_to_all = allows_non_write_users(step)
            severity = "high" if open_to_all else "medium"
            message = (f"Job '{job_name}' runs {agent} on {', '.join(sorted(events))} events (step: '{step_name}'). The agent "
                       "reads issue, pull request and comment text written by outside contributors, which can carry "
                       "injected instructions" + (", and allowed_non_write_users lets anyone trigger it." if open_to_all else "."))
        else:
            continue
        issues.append(RULE.issue(
            message,
            severity=severity,
            job=job_name,
            step=step_name,
            evidence={"job": job_name, "step": step_name, "agent": agent,
                      "untrusted_contexts": contexts, "triggers": sorted(events)},
            recommendation="Never interpolate event text into an agent's prompt; let the agent fetch it as data. Run agents on untrusted "
                           "events with a read-only token, no secrets besides the model key, a tool allow-list without a shell, "
                           "and only for users with write access.",
        ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return agent_line(issue, content)
