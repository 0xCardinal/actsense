"""Tell attacker-controllable GitHub context apart from safe context.

An expression is dangerous when it expands to text an outside contributor can
choose: issue/PR/comment titles and bodies, branch names, commit messages,
author names/emails, labels, wiki page names. IDs, numbers, SHAs, URLs and
anything describing the *base* repository are not attacker-chosen.
"""
import re
from typing import Any, Dict, List, Optional

from rules.github_actions.helpers.workflow import iter_jobs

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


def _env_block(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def env_for_step(workflow: Dict[str, Any], job: Dict[str, Any], step: Dict[str, Any]) -> Dict[str, Any]:
    """The env: a step sees: workflow, then job, then step, later ones winning."""
    env: Dict[str, Any] = {}
    for block in (workflow.get("env"), job.get("env"), step.get("env")):
        env.update({str(k): v for k, v in _env_block(block).items()})
    return env


def tainted_env_vars(workflow: Dict[str, Any], job: Dict[str, Any], step: Dict[str, Any]) -> Dict[str, List[str]]:
    """Env vars the step sees whose value expands attacker-controllable context, with that context."""
    return {
        name: risky_contexts_in(value)
        for name, value in env_for_step(workflow, job, step).items()
        if _is_shell_variable_name(name) and risky_contexts_in(value)
    }


def references_any(line: str, variables) -> List[str]:
    """The shell variables of ``variables`` that ``line`` expands ($VAR or ${VAR}; $env:VAR in PowerShell)."""
    found = [v for v in variables if _references_shell_variable(line, v) or f"$env:{v}".lower() in line.lower()]
    return found


def without_single_quoted(line: str) -> str:
    """``line`` with single-quoted shell strings blanked out, since the shell does not expand variables in them.

    A single quote inside a double-quoted string is a literal character, so
    ``"print('$X')"`` still expands ``$X``.
    """
    out, in_double, in_single = [], False, False
    for ch in line:
        if in_single:
            if ch == "'":
                in_single = False
                out.append("'")
            continue
        if ch == '"':
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = True
        out.append(ch)
    return "".join(out)


def tainted_run_steps(workflow: Dict[str, Any]):
    """Yield (job_name, job, step, run, tainted) for run steps that see attacker-controllable data.

    ``tainted`` maps each shell variable carrying that data to the contexts it
    came from: variables set from ``env:`` and variables the script assigns
    from a ``${{ }}`` expression. A step that interpolates risky context
    directly is yielded too, with whatever variables it taints.
    """
    for job_name, job in iter_jobs(workflow):
        for step in job.get("steps", []) or []:
            if not isinstance(step, dict):
                continue
            run = step.get("run")
            if not isinstance(run, str) or not run:
                continue
            tainted = tainted_env_vars(workflow, job, step)
            for line in run.splitlines():
                assigned = _assigned_shell_variable(line)
                if assigned and has_risky_context(line):
                    tainted[assigned] = risky_contexts_in(line)
                elif assigned and references_any(line.split("=", 1)[1], tainted):
                    tainted[assigned] = sorted({c for v in references_any(line.split("=", 1)[1], tainted) for c in tainted[v]})
            if tainted or has_risky_context(run):
                yield job_name, job, step, run, tainted


# Runner files a step can write, and the name each sink is reported under.
ENV_FILE_SINKS = (
    (("GITHUB_ENV", "GITHUB_PATH"), "GITHUB_ENV/GITHUB_PATH"),
    (("GITHUB_OUTPUT",), "GITHUB_OUTPUT"),
    (("GITHUB_STEP_SUMMARY",), "GITHUB_STEP_SUMMARY"),
)


def env_file_writes(workflow: Dict[str, Any]):
    """Yield (job_name, step, sink) for run steps that write untrusted data to a runner file.

    ``sink`` is ``"GITHUB_ENV/GITHUB_PATH"``, ``"GITHUB_OUTPUT"`` or
    ``"GITHUB_STEP_SUMMARY"``; each sink is reported at most once per step.
    The untrusted value can be interpolated on the writing line, or reach it
    through a shell variable set earlier in the script or through the step's
    ``env:`` (``env: {TITLE: ${{ github.event.issue.title }}}`` then
    ``echo "T=$TITLE" >> $GITHUB_ENV``, where a newline in the title adds a
    variable of the attacker's choosing). It must be on the line that writes
    to the sink, to avoid coincidental co-occurrence.
    """
    for job_name, _job, step, run, tainted in tainted_run_steps(workflow):
        reported = set()
        for line in run.splitlines():
            if not (has_risky_context(line) or references_any(line, tainted)):
                continue
            for files, sink in ENV_FILE_SINKS:
                if sink not in reported and any(f in line for f in files):
                    reported.add(sink)
                    yield job_name, step, sink
