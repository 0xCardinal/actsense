"""A fix for a finding written against the workflow file itself, for the common cases.

Each handler edits the file's lines the way a reviewer would and says what it
did. The result is a list of rows (unchanged, removed, added) that the UI
shows as the file with the change in place. Findings without a handler get
no rows; the UI then falls back to the example from the check's docs page.

Handled:

* expressions in ``run:`` -> moved into the step's ``env:`` and used quoted
* a checkout of the pull request's head -> the ``ref:`` is removed (base commit)
* checkout persisting the token -> ``persist-credentials: false``
* submodules of pull request code -> ``submodules: false``
* ``permissions: write-all`` / write scopes on a read-only workflow -> read-only
* no ``permissions:`` at all -> a read-only block before ``jobs:``
"""
import difflib
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from rules.common.lines import job_line_range
from rules.github_actions.helpers.injection import risky_contexts_in
from rules.github_actions.helpers.triggers import PR_HEAD_REF_MARKERS

_EXPR_RE = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _key_indent(line: str) -> int:
    """Indent of the key on a line, counting a leading '- ' as indentation."""
    stripped = line.lstrip()
    return _indent(line) + (2 if stripped.startswith("- ") else 0)


def _block_end(lines: List[str], start: int, indent: int) -> int:
    """Index after the last line indented deeper than ``indent`` following ``start``."""
    end = start + 1
    while end < len(lines) and (not lines[end].strip() or _indent(lines[end]) > indent):
        end += 1
    return end


def _step_bounds(lines: List[str], index: int, job_start: int, job_end: int) -> Optional[Tuple[int, int, int]]:
    """(start, end, key indent) of the step (``- ...`` item) containing line ``index``."""
    for start in range(index, job_start - 1, -1):
        if lines[start].lstrip().startswith("- ") and start >= job_start:
            dash = _indent(lines[start])
            end = start + 1
            while end < job_end and (not lines[end].strip() or _indent(lines[end]) > dash):
                end += 1
            if start <= index < end:
                return start, end, dash + 2
    return None


def _find_key(lines: List[str], key: str, start: int, end: int, indent: int) -> Optional[int]:
    pattern = re.compile(rf"^\s*(?:-\s+)?{re.escape(key)}\s*:")
    for i in range(start, end):
        if pattern.match(lines[i]) and _key_indent(lines[i]) == indent:
            return i
    return None


def _var_name(expression: str) -> str:
    parts = [p for p in re.split(r"[.\[\]'\"]+", expression) if p and p not in ("github", "event")]
    if expression.startswith("inputs.") or expression.startswith("github.event.inputs."):
        name = "INPUT_" + parts[-1]
    else:
        name = "_".join(parts[-2:]) if len(parts) > 1 else parts[-1]
    return re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_").upper() or "VALUE"


def _inside_double_quotes(line: str, position: int) -> bool:
    count = 0
    for i, ch in enumerate(line[:position]):
        if ch == '"' and (i == 0 or line[i - 1] != "\\"):
            count += 1
    return count % 2 == 1


def _risky(expression: str, issue_type: str) -> bool:
    if risky_contexts_in("${{ " + expression + " }}"):
        return True
    return issue_type in ("code_injection_via_input", "unvalidated_workflow_input") and bool(
        re.match(r"(github\.event\.)?inputs\.", expression))


# ---------- handlers: (lines, issue, job range) -> summary or None, editing lines in place ----------

def _move_to_env(lines: List[str], issue: Dict[str, Any], job: Tuple[int, int]) -> Optional[str]:
    index = (issue.get("line_number") or 0) - 1
    if not 0 <= index < len(lines):
        return None
    step = _step_bounds(lines, index, *job)
    if not step:
        return None
    start, end, key_indent = step
    run_line = _find_key(lines, "run", start, end, key_indent)
    if run_line is None:
        return None
    run_end = _block_end(lines, run_line, key_indent) if lines[run_line].rstrip().endswith(("|", ">", "|-", ">-")) else run_line + 1
    variables: Dict[str, str] = {}
    for i in range(run_line, run_end):
        line = lines[i]
        out, last = [], 0
        for match in _EXPR_RE.finditer(line):
            expression = match.group(1)
            if not _risky(expression, issue.get("type", "")):
                continue
            name = variables.get(expression) or _var_name(expression)
            while name in variables.values() and variables.get(expression) != name:
                name += "_"
            variables[expression] = name
            out.append(line[last:match.start()])
            out.append(f"${{{name}}}" if _inside_double_quotes(line, match.start()) else f'"${{{name}}}"')
            last = match.end()
        if out:
            lines[i] = "".join(out) + line[last:]
    if not variables:
        return None
    pad = " " * key_indent
    env_line = _find_key(lines, "env", start, end, key_indent)
    entries = [f"{pad}  {name}: ${{{{ {expression} }}}}" for expression, name in variables.items()]
    if env_line is not None:
        lines[env_line + 1:env_line + 1] = entries
    elif lines[run_line].lstrip().startswith("- "):
        lines[run_end:run_end] = [f"{pad}env:"] + entries
    else:
        lines[run_line:run_line] = [f"{pad}env:"] + entries
    names = ", ".join(f"${n}" for n in variables.values())
    return (f"Pass the untrusted value{'s' if len(variables) > 1 else ''} through env: and use "
            f"{names} quoted, so the shell treats {'them' if len(variables) > 1 else 'it'} as data, not code.")


def _checkout_base(lines: List[str], issue: Dict[str, Any], job: Tuple[int, int]) -> Optional[str]:
    removed = False
    for i in range(job[1] - 1, job[0] - 1, -1):
        stripped = lines[i].strip().lower()
        if stripped.startswith("ref:") and any(m in stripped for m in PR_HEAD_REF_MARKERS):
            with_line = i - 1 if lines[i - 1].strip() == "with:" else None
            only_child = with_line is not None and (i + 1 >= len(lines) or _indent(lines[i + 1]) <= _indent(lines[with_line]))
            del lines[i]
            if only_child:
                del lines[with_line]
            removed = True
    if issue.get("type") == "untrusted_submodule_checkout":
        for i in range(job[0], min(job[1], len(lines))):
            if re.match(r"^\s*submodules\s*:\s*(true|recursive)\s*$", lines[i], re.I):
                lines[i] = re.sub(r":\s*\S+", ": false", lines[i], count=1)
                removed = True
    if not removed:
        return None
    return ("Check out the base commit instead of the pull request's code. If this job needs the pull request's "
            "code, run it from a pull_request workflow, which has no secrets for forks.")


def _no_persisted_token(lines: List[str], issue: Dict[str, Any], job: Tuple[int, int]) -> Optional[str]:
    changed = False
    i = job[0]
    while i < min(job[1], len(lines)):
        if "actions/checkout" in lines[i]:
            step = _step_bounds(lines, i, job[0], min(job[1], len(lines)))
            if step:
                start, end, key_indent = step
                if any("persist-credentials" in lines[k] for k in range(start, end)):
                    i = end
                    continue
                pad = " " * key_indent
                with_line = _find_key(lines, "with", start, end, key_indent)
                if with_line is not None:
                    lines.insert(with_line + 1, f"{pad}  persist-credentials: false")
                else:
                    lines[end:end] = [f"{pad}with:", f"{pad}  persist-credentials: false"]
                changed = True
                job = (job[0], job[1] + 2)
                i = end + 2
                continue
        i += 1
    return "Don't leave the token in .git/config after checkout." if changed else None


def _read_only(lines: List[str], issue: Dict[str, Any], job: Tuple[int, int]) -> Optional[str]:
    for start, end in (job, (0, len(lines))):
        for i in range(start, min(end, len(lines))):
            match = re.match(r"^(\s*)permissions\s*:\s*write-all\s*$", lines[i])
            if match:
                lines[i:i + 1] = [f"{match.group(1)}permissions:", f"{match.group(1)}  contents: read"]
                return "Replace write-all with read-only permissions, then add back only the scopes the job uses."
    if issue.get("type") == "excessive_write_permissions":
        changed = False
        for i in range(job[0], min(job[1], len(lines))):
            if re.match(r"^\s*[a-z-]+\s*:\s*write\s*$", lines[i]):
                lines[i] = re.sub(r":\s*write", ": read", lines[i])
                changed = True
        if changed:
            return "This workflow only reads, so its token does not need write scopes."
    return None


def _add_permissions(lines: List[str], issue: Dict[str, Any], job: Tuple[int, int]) -> Optional[str]:
    jobs_line = next((i for i, l in enumerate(lines) if re.match(r"^jobs\s*:", l)), None)
    if jobs_line is None:
        return None
    lines[jobs_line:jobs_line] = ["permissions:", "  contents: read", ""]
    return "Declare read-only permissions, so the token does not get the repository's (possibly write) default."


HANDLERS: Dict[str, Callable[[List[str], Dict[str, Any], Tuple[int, int]], Optional[str]]] = {
    "shell_injection": _move_to_env,
    "risky_context_usage": _move_to_env,
    "potential_script_injection": _move_to_env,
    "code_injection_via_input": _move_to_env,
    "insecure_pull_request_target": _checkout_base,
    "untrusted_docker_build": _checkout_base,
    "untrusted_submodule_checkout": _checkout_base,
    "unsafe_checkout_ref": _checkout_base,
    "mcp_config_poisoning": _checkout_base,
    "unsafe_checkout": _no_persisted_token,
    "github_token_write_all": _read_only,
    "overly_permissive": _read_only,
    "self_hosted_runner_write_all": _read_only,
    "excessive_write_permissions": _read_only,
    "missing_permissions": _add_permissions,
}


def file_fix(issue: Dict[str, Any], content: Optional[str]) -> Optional[Dict[str, Any]]:
    """``{summary, rows}`` with the fix applied to this file, or None when no handler applies."""
    handler = HANDLERS.get(str(issue.get("type")))
    if not handler or not content:
        return None
    old = content.split("\n")
    new = list(old)
    bounds = job_line_range(content, issue.get("job")) if issue.get("job") else None
    try:
        summary = handler(new, issue, bounds or (0, len(new)))
    except (IndexError, ValueError):
        return None
    if not summary or new == old:
        return None
    rows: List[Dict[str, Any]] = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, old, new, autojunk=False).get_opcodes():
        if tag == "equal":
            rows += [{"kind": "same", "old": i + 1, "text": old[i]} for i in range(i1, i2)]
            continue
        rows += [{"kind": "del", "old": i + 1, "text": old[i]} for i in range(i1, i2)]
        rows += [{"kind": "add", "old": None, "text": new[j]} for j in range(j1, j2)]
    return {"summary": summary, "rows": rows}
