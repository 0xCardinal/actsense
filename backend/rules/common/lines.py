"""Map an issue back to a line in the file it was found in."""
import re
from typing import Optional, Tuple


def find_line_number(content: str, search_text: str, context: Optional[str] = None) -> Optional[int]:
    """Return the first line containing ``search_text`` (case-insensitive).

    With ``context``, the line must also have ``context`` within five lines of it,
    which is how an issue is tied to its job or step.
    """
    if not content:
        return None
    lines = content.split('\n')
    for i, line in enumerate(lines, 1):
        if search_text.lower() in line.lower():
            if context:
                start = max(0, i - 5)
                end = min(len(lines), i + 5)
                context_area = '\n'.join(lines[start:end]).lower()
                if context.lower() in context_area:
                    return i
            else:
                return i
    return None


def find_line_in_block(content: str, block: str, search_text: str) -> Optional[int]:
    """The first line containing ``search_text`` inside top-level YAML key ``block``.

    Falls back to the line of ``block:`` itself, or None if there is no such key.
    """
    if not content or not block:
        return None
    lines = content.split('\n')
    start = next((i for i, line in enumerate(lines) if line.rstrip().startswith(f"{block}:") or line.startswith(f'"{block}":')), None)
    if start is None:
        return None
    for i in range(start + 1, len(lines)):
        line = lines[i]
        if line and not line[0].isspace() and not line.startswith("#"):
            break  # next top-level key
        if search_text.lower() in line.lower():
            return i + 1
    return start + 1


def job_line_range(content: str, job: Optional[str]) -> Optional[Tuple[int, int]]:
    """0-based (first, end) line indexes of the body of ``jobs.<job>``, or None when it is not there."""
    if not content or not job:
        return None
    lines = content.split("\n")
    jobs_at = next((i for i, line in enumerate(lines) if re.match(r'^jobs\s*:\s*(#.*)?$', line)), None)
    if jobs_at is None:
        return None
    header = re.compile(r'^(\s+)["\']?' + re.escape(job) + r'["\']?\s*:\s*(#.*)?$')
    for start in range(jobs_at + 1, len(lines)):
        match = header.match(lines[start])
        if match:
            indent = len(match.group(1))
            for end in range(start + 1, len(lines)):
                stripped = lines[end].strip()
                if stripped and not stripped.startswith("#") and len(lines[end]) - len(lines[end].lstrip()) <= indent:
                    return start + 1, end
            return start + 1, len(lines)
    return None


def find_line_in_job(content: str, job: Optional[str], *search_texts: str) -> Optional[int]:
    """The first line inside ``jobs.<job>`` that contains one of ``search_texts``, tried in order.

    Unlike ``find_line_number``'s five-line window, this searches the job's
    whole block, so a step far below the job's name is still found. Returns
    None when the job or the text is not there.
    """
    bounds = job_line_range(content, job)
    if not bounds:
        return None
    lines = content.split("\n")
    for text in search_texts:
        if not text:
            continue
        for i in range(*bounds):
            if text.lower() in lines[i].lower():
                return i + 1
    return None
