"""AI agents run over a checkout of pull request code.

Coding agents load their configuration from the working tree: MCP servers
(``.mcp.json``), hooks and permissions (``.claude/settings.json``), and
instruction files (``CLAUDE.md``, ``AGENTS.md``, ``GEMINI.md``,
``.github/copilot-instructions.md``). When the tree is a fork's pull request
in a privileged workflow, the attacker chooses which servers start, which
commands the hooks run, and what the agent is told, all with the workflow's
secrets.
"""
from rules.github_actions.helpers.ai import agent_line, is_agent_step, step_with
from rules.github_actions.helpers.triggers import runs_untrusted_code, steps_after_untrusted_checkout
from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="mcp_config_poisoning",
    severity="critical",
    severities=("high",),
    category="AI & Agentic Workflows",
)

CONFIG_FILES = (".mcp.json", ".claude/settings.json", "CLAUDE.md", "AGENTS.md", "GEMINI.md",
                ".github/copilot-instructions.md", ".cursor/mcp.json", ".gemini/settings.json")


@RULE.check
def check(workflow):
    issues = []
    for job_name, job in iter_jobs(workflow):
        events = runs_untrusted_code(workflow, job)
        if not events:
            continue
        for step in steps_after_untrusted_checkout(job):
            if not is_agent_step(step):
                continue
            step_name = step.get("name", "unnamed")
            agent = str(step.get("uses") or "agent CLI")
            mcp_config = step_with(step).get("mcp_config") or step_with(step).get("settings")
            issues.append(RULE.issue(
                f"Job '{job_name}' runs {agent} after checking out pull request code under {', '.join(events)} (step: '{step_name}'). "
                "The agent loads MCP servers, hooks and instructions from that checkout, so the pull request decides what it "
                "runs and is told.",
                severity="critical" if "pull_request_target" in events or "issue_comment" in events else "high",
                job=job_name,
                step=step_name,
                evidence={"job": job_name, "step": step_name, "agent": agent, "triggers": events,
                          "config_files": list(CONFIG_FILES), "mcp_config": str(mcp_config) if mcp_config else None},
                recommendation="Run agents on the base branch's code, or check the pull request out into a subdirectory the agent "
                               "does not start in and delete its agent configuration first; pass MCP configuration inline "
                               "from the workflow, never from the workspace.",
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    return agent_line(issue, content)
