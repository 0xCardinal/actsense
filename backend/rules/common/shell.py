"""Split ``run:`` scripts into commands without a full shell parser."""
import shlex
from typing import List

SHELL_SEPARATORS = {"&&", "||", ";", "|"}


def split_shell_tokens(line: str) -> List[str]:
    """Split a shell-like line into bounded tokens for lightweight command checks."""
    spaced = line.replace("&&", " && ").replace("||", " || ")
    spaced = spaced.replace(";", " ; ").replace("|", " | ")
    try:
        return shlex.split(spaced, comments=False, posix=True)
    except ValueError:
        return spaced.split()


def iter_shell_command_tokens(run: str):
    """Yield token groups for shell commands separated by common operators."""
    for line in run.splitlines():
        current = []
        for token in split_shell_tokens(line):
            if token in SHELL_SEPARATORS:
                if current:
                    yield current
                    current = []
                continue
            current.append(token)
        if current:
            yield current
