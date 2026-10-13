"""Tell attacker-controllable GitHub context apart from safe context.

An expression is dangerous when it expands to text an outside contributor can
choose: issue/PR/comment titles and bodies, branch names, commit messages,
author names/emails, labels, wiki page names. IDs, numbers, SHAs, URLs and
anything describing the *base* repository are not attacker-chosen.
"""
import re
from typing import Any, Dict, List, Optional

from rules.github_actions.helpers.workflow import iter_run_steps

_EXPRESSION_RE = re.compile(r'\$\{\{(.*?)\}\}', re.DOTALL)
_CONTEXT_PATH_RE = re.compile(r'\bgithub\.(?:event(?:\.[A-Za-z0-9_*-]+|\[[^\]]*\])+|head_ref\b|ref_name\b)')
_RISKY_LEAVES = {
    "body", "title", "message", "name", "ref", "head_ref", "head_branch",
    "label", "default_branch", "email", "page_name", "description",
}
_SAFE_CONTEXT_PREFIXES = (
    "github.event.repository.",    # the base repository
    "github.event.organization.",
    "github.event.enterprise.",
    "github.event.installation.",
    "github.event.sender.",        # login is restricted to [A-Za-z0-9-]
    "github.event.inputs.",        # workflow_dispatch inputs: see code_injection_via_input
)


def risky_contexts_in(value: Any) -> List[str]:
    """Return attacker-controllable GitHub context paths used inside ${{ }} in value."""
    if not isinstance(value, str) or "${{" not in value:
        return []
    found: List[str] = []
    for expression in _EXPRESSION_RE.findall(value):
        for match in _CONTEXT_PATH_RE.finditer(expression):
            path = match.group(0)
            lowered = path.lower()
            if lowered in ("github.head_ref", "github.ref_name"):
                risky = True
            elif lowered.startswith(_SAFE_CONTEXT_PREFIXES):
                risky = False
            else:
                leaf = re.split(r'[.\[]', lowered.rstrip("]"))[-1].strip("'\"")
                risky = leaf in _RISKY_LEAVES
            if risky and path not in found:
                found.append(path)
    return found


def has_risky_context(value: str) -> bool:
    """Return True when a GitHub expression references attacker-controlled context."""
    return bool(risky_contexts_in(value))


def _is_shell_variable_name(value: str) -> bool:
    if not value:
        return False
    return (value[0].isalpha() or value[0] == "_") and all(
        ch.isalnum() or ch == "_" for ch in value
    )


def _assigned_shell_variable(line: str) -> Optional[str]:
    stripped = line.lstrip()
    if stripped.startswith("export "):
        stripped = stripped[len("export "):].lstrip()
    if "=" not in stripped:
        return None
    name = stripped.split("=", 1)[0].strip()
    return name if _is_shell_variable_name(name) else None


def _references_shell_variable(line: str, variable: str) -> bool:
    braced = f"${{{variable}}}"
    if braced in line:
        return True
    needle = f"${variable}"
    start = 0
    while True:
        idx = line.find(needle, start)
        if idx == -1:
            return False
        end = idx + len(needle)
        if end == len(line) or not (line[end].isalnum() or line[end] == "_"):
            return True
        start = end


def env_file_writes(workflow: Dict[str, Any]):
    """Yield (job_name, step, sink) for run steps that write untrusted context to a runner file.

    ``sink`` is ``"GITHUB_ENV/GITHUB_PATH"`` or ``"GITHUB_OUTPUT"``; at most one
    write is reported per step. A value first stored in a shell variable and
    written on a later line (``TITLE="${{ ... }}"; echo "T=$TITLE" >> $GITHUB_ENV``)
    still counts, but the untrusted value must be on the line that writes to
    the sink, to avoid coincidental co-occurrence.
    """
    for job_name, step, run in iter_run_steps(workflow):
        if not has_risky_context(run):
            continue
        tainted = set()
        for line in run.splitlines():
            assigned = _assigned_shell_variable(line)
            if assigned and has_risky_context(line):
                tainted.add(assigned)

        for line in run.splitlines():
            if not (has_risky_context(line) or any(_references_shell_variable(line, v) for v in tainted)):
                continue
            if "GITHUB_ENV" in line or "GITHUB_PATH" in line:
                yield job_name, step, "GITHUB_ENV/GITHUB_PATH"
                break
            if "GITHUB_OUTPUT" in line:
                yield job_name, step, "GITHUB_OUTPUT"
                break
