"""Recognise AI agent and LLM steps in a workflow.

An agent step reads text (issues, pull requests, comments, files in the
checkout) and acts on it with tools: a shell, the GitHub token, MCP servers.
Text an outsider wrote is therefore an instruction channel into the agent.
"""
import re
from typing import Any, Dict, List, Optional

from rules.common.lines import find_line_in_job, job_line_range

# Actions that run a coding agent with tools.
AGENT_ACTIONS = (
    "anthropics/claude-code-action",
    "anthropics/claude-code-base-action",
    "openai/codex-action",
    "google-github-actions/run-gemini-cli",
    "google-gemini/gemini-cli-action",
    "qwenlm/qwen-code-action",
    "sst/opencode",
    "warpdotdev/warp-agent-action",
    "paul-gauthier/aider",
    "cline/cline",
    "cursor/",
)
# Actions that call a model and return its text, without tools of their own.
LLM_ACTIONS = (
    "actions/ai-inference",
    "github/models",
    "openai/",
    "anthropics/",
    "google-gemini/",
    "huggingface/",
    "mistralai/",
)
# Agent CLIs started from a run: step.
AGENT_CLI_RE = re.compile(
    r'(?:^|[\s;&|(`$])(?:npx\s+(?:-y\s+)?@anthropic-ai/claude-code|claude|codex|gemini|aider|opencode|qwen|cursor-agent|goose|amp)\s'
    r'(?:[^\n]*\s)?(?:-p\b|--print\b|exec\b|--message\b|run\b|--prompt\b|-m\b)',
    re.MULTILINE,
)
# Inputs that carry the prompt or instructions given to the model.
PROMPT_INPUTS = (
    "prompt", "direct_prompt", "override_prompt", "custom_instructions", "system_prompt",
    "append_system_prompt", "prompt-file", "prompt_file", "input", "message", "instructions",
    "codex_args", "gemini_args", "claude_args",
)
# Inputs or arguments that hand the agent an unrestricted shell or skip its approvals.
UNRESTRICTED_MARKERS = (
    "--dangerously-skip-permissions", "bypasspermissions", "--yolo", "--full-auto",
    "danger-full-access", "--approval-mode yolo", "--approval-mode=yolo", "--auto-approve",
)
_ANY_BASH_RE = re.compile(r'(?:^|[\s,"\'\[])bash(?:\(\s*\*?\s*(?::\s*\*)?\s*\))?(?=$|[\s,"\'\]])', re.IGNORECASE)


def _uses(step: Dict[str, Any]) -> str:
    uses = step.get("uses", "")
    return uses.lower() if isinstance(uses, str) else ""


def is_agent_step(step: Dict[str, Any]) -> bool:
    """Whether the step runs a tool-using coding agent (action or CLI)."""
    uses = _uses(step)
    if any(uses.startswith(a) for a in AGENT_ACTIONS):
        return True
    run = step.get("run")
    return isinstance(run, str) and bool(AGENT_CLI_RE.search(run))


def is_llm_step(step: Dict[str, Any]) -> bool:
    """Whether the step calls a model (agents included)."""
    uses = _uses(step)
    return is_agent_step(step) or any(uses.startswith(a) for a in LLM_ACTIONS)


def step_with(step: Dict[str, Any]) -> Dict[str, Any]:
    with_params = step.get("with")
    return with_params if isinstance(with_params, dict) else {}


def prompt_texts(step: Dict[str, Any]) -> List[str]:
    """The texts a step gives the model as instructions: prompt inputs, or the run script."""
    texts = [str(v) for k, v in step_with(step).items() if str(k).lower() in PROMPT_INPUTS and v is not None]
    run = step.get("run")
    if isinstance(run, str) and AGENT_CLI_RE.search(run):
        texts.append(run)
    return texts


def all_step_text(step: Dict[str, Any]) -> str:
    """Every input and the run script of a step, as one lowercase string."""
    parts = [str(v) for v in step_with(step).values()]
    run = step.get("run")
    if isinstance(run, str):
        parts.append(run)
    return "\n".join(parts).lower()


def unrestricted_capabilities(step: Dict[str, Any]) -> List[str]:
    """What gives this agent an unrestricted shell or skips its approval prompts."""
    found: List[str] = []
    text = all_step_text(step)
    for marker in UNRESTRICTED_MARKERS:
        if marker in text and marker not in found:
            found.append(marker)
    for key, value in step_with(step).items():
        key = str(key).lower()
        if key in ("allowed_tools", "allowedtools", "allowed-tools") and _ANY_BASH_RE.search(str(value)):
            found.append(f"{key}: unrestricted Bash")
        if key in ("sandbox", "sandbox_mode") and "danger" in str(value).lower():
            found.append(f"{key}: {value}")
        if key == "allowed_non_write_users" and str(value).strip():
            found.append(f"allowed_non_write_users: {value}")
    return found


def allows_non_write_users(step: Dict[str, Any]) -> bool:
    """Whether the agent action has been told to accept triggers from users without write access."""
    value = step_with(step).get("allowed_non_write_users")
    return value is not None and str(value).strip() != ""


def agent_line(issue: Dict[str, Any], content: str) -> Optional[int]:
    """The line of an issue's agent step: its ``uses:`` line, or the line that starts the agent CLI."""
    agent = issue.get("evidence", {}).get("agent", "")
    if agent and agent != "agent CLI":
        return find_line_in_job(content, issue.get("job"), agent.split("@")[0])
    bounds = job_line_range(content, issue.get("job"))
    if bounds:
        lines = content.split("\n")
        for i in range(*bounds):
            if AGENT_CLI_RE.search(lines[i] + " "):
                return i + 1
    return find_line_in_job(content, issue.get("job"), "run:")
