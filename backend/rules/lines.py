"""Map an issue back to a line in the file it was found in."""
from typing import Optional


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
