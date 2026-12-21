"""Which lines of a workflow file a finding depends on, so a reviewer can see them in place.

Roles, in reading order:

* ``trigger``: the ``on:`` events the workflow runs on
* ``condition``: the ``if:`` / ``environment:`` lines in front of the job (its gates)
* ``finding``: the line the rule flagged
* ``permissions``: the job's (or else the workflow's) ``permissions:`` block
* ``secret``: lines in the job that reference ``secrets.*``

Line numbers are 1-based and found by text, the same way rule line numbers are.
"""
import re
from typing import Any, Dict, List, Optional

from rules.common.lines import job_line_range

ROLE_LABEL = {
    "trigger": "Trigger",
    "condition": "Condition",
    "finding": "Flagged line",
    "permissions": "Permissions",
    "secret": "Secret",
}
_SECRET_RE = re.compile(r"secrets\.([A-Za-z0-9_]+)")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _block(lines: List[str], start: int) -> range:
    """0-based indexes of the line at ``start`` and the lines indented under it."""
    end = start + 1
    while end < len(lines) and (not lines[end].strip() or _indent(lines[end]) > _indent(lines[start])):
        end += 1
    return range(start, end)


def _key_line(lines: List[str], key: str, start: int, end: int, indent: Optional[int] = None) -> Optional[int]:
    pattern = re.compile(rf'^\s*["\']?{re.escape(key)}["\']?\s*:')
    for i in range(start, end):
        if pattern.match(lines[i]) and (indent is None or _indent(lines[i]) == indent):
            return i
    return None


def involved_lines(issue: Dict[str, Any], content: Optional[str]) -> List[Dict[str, Any]]:
    """``[{line, role, label}]`` for the lines a finding involves, sorted by line, one role per line."""
    if not content:
        return []
    lines = content.split("\n")
    found: Dict[int, str] = {}

    def mark(index: Optional[int], role: str) -> None:
        # Blank lines inside a block are left unmarked, so a highlight ends where the YAML does.
        if index is not None and 0 <= index < len(lines) and index not in found and lines[index].strip():
            found[index] = role

    on_line = next((i for i, l in enumerate(lines) if re.match(r'^["\']?(on|true)["\']?\s*:', l)), None)
    if on_line is not None:
        for i in _block(lines, on_line):
            if lines[i].strip() and not lines[i].strip().startswith("#"):
                mark(i, "trigger")
            if i - on_line > 12:
                break

    line_number = issue.get("line_number")
    if isinstance(line_number, int) and line_number > 0:
        mark(line_number - 1, "finding")

    job = issue.get("job")
    bounds = job_line_range(content, job) if job else None
    if bounds:
        start, end = bounds
        job_indent = min((_indent(lines[i]) for i in range(start, end) if lines[i].strip()), default=None)
        for key in ("if", "environment"):
            index = _key_line(lines, key, start, end, job_indent)
            if index is not None:
                for i in _block(lines, index):
                    mark(i, "condition")
        step_name = issue.get("step")
        if step_name and step_name != "unnamed":
            name_line = next((i for i in range(start, end) if re.search(rf'name:\s*["\']?{re.escape(step_name)}', lines[i])), None)
            if name_line is not None:
                step_if = _key_line(lines, "if", name_line, min(end, name_line + 8))
                mark(step_if, "condition")
        permissions = _key_line(lines, "permissions", start, end, job_indent)
        for i in range(start, end):
            if _SECRET_RE.search(lines[i]) and "GITHUB_TOKEN" not in lines[i]:
                mark(i, "secret")
    else:
        permissions = None
    if permissions is None:
        permissions = _key_line(lines, "permissions", 0, len(lines), 0)
    if permissions is not None:
        for i in _block(lines, permissions):
            mark(i, "permissions")

    items = [{"line": i + 1, "role": role, "label": ROLE_LABEL[role]} for i, role in sorted(found.items())]
    # One note per block of consecutive lines with the same role, on its last line.
    for index, item in enumerate(items):
        following = items[index + 1] if index + 1 < len(items) else None
        if not following or following["role"] != item["role"] or following["line"] != item["line"] + 1:
            note = _note(item["role"], issue, lines, item["line"])
            if note:
                item["note"] = note
    return items


def _first_sentence(text: str) -> str:
    text = re.sub(r"\s+", " ", str(text or "")).strip()
    match = re.match(r"(.+?[.!?])(\s|$)", text)
    return match.group(1) if match else text


def _note(role: str, issue: Dict[str, Any], lines: List[str], line: int) -> Optional[str]:
    """Why a block of lines matters for this finding, in one or two sentences."""
    path = issue.get("exploit_path") or {}
    if role == "trigger":
        triggers = path.get("triggers") or []
        if triggers:
            return (f"Starts on {', '.join(triggers)}, which people without write access can trigger. "
                    "Everything below runs with this workflow's token and secrets.")
        return "Only people who can push or run workflows can start this, so it is not reachable from outside."
    if role == "condition":
        gates = issue.get("gates") or []
        if not gates:
            return "This condition does not decide who can run the job, so it does not keep outsiders out."
        return " ".join(f"{g.get('strength', '').capitalize()} gate: {g.get('note', '')}" for g in gates).strip()
    if role == "finding":
        return _first_sentence(issue.get("message")) or None
    if role == "permissions":
        scopes = [s for s in (path.get("write_scopes") or []) if s != "default"]
        if scopes:
            return (f"The job's token can write {', '.join(scopes)}. If the job does not need that, read-only "
                    "permissions limit what a mistake here can change.")
        return "Read-only token: this limits what the job can change."
    if role == "secret":
        names = path.get("secrets") or sorted(set(_SECRET_RE.findall(lines[line - 1])))
        if names:
            return f"{', '.join(names)} {'is' if len(names) == 1 else 'are'} available to this job."
    return None
