"""Find package installs that are not pinned to an exact version."""
from typing import List

from rules.github_actions.helpers.shell import SHELL_SEPARATORS, split_shell_tokens


def _command_tail(tokens: List[str], command_index: int, subcommands: set) -> List[str]:
    """Return package arguments after a command/subcommand pair until a shell separator."""
    if command_index + 1 >= len(tokens):
        return []
    if tokens[command_index + 1].lower() not in subcommands:
        return []
    tail = []
    for token in tokens[command_index + 2:]:
        if token in SHELL_SEPARATORS:
            break
        tail.append(token)
    return tail


def npm_unpinned_packages(run: str) -> List[str]:
    """Return npm package specs installed without immutable version pins."""
    unpinned = []
    for line in run.splitlines():
        tokens = split_shell_tokens(line)
        for idx, token in enumerate(tokens):
            if token.lower() != "npm":
                continue
            for token in _command_tail(tokens, idx, {"install", "i", "add"}):
                token = token.strip("'\"")
                if not token or token.startswith("-"):
                    continue
                if token in (".", "./") or token.startswith(("./", "../", "$", "${{")):
                    continue
                if token.endswith((".tgz", ".tar.gz")) or "://" in token:
                    continue
                if token == "@latest" or token.endswith("@latest"):
                    unpinned.append(token)
                    continue
                # Scoped package pins look like @scope/name@1.2.3; unscoped pins
                # look like name@1.2.3. Bare @scope/name is unpinned.
                if token.startswith("@"):
                    if token.count("@") < 2:
                        unpinned.append(token)
                elif "@" not in token:
                    unpinned.append(token)
            break
    return unpinned


def _pip_install_tokens(tokens: List[str], idx: int) -> List[str]:
    token = tokens[idx].lower()
    if token in ("pip", "pip3"):
        if idx + 1 < len(tokens) and tokens[idx + 1].lower() == "install":
            tail = []
            for item in tokens[idx + 2:]:
                if item in SHELL_SEPARATORS:
                    break
                tail.append(item)
            return tail
        return []
    if token in ("python", "python3") and idx + 3 < len(tokens):
        if tokens[idx + 1] == "-m" and tokens[idx + 2].lower() in ("pip", "pip3") and tokens[idx + 3].lower() == "install":
            tail = []
            for item in tokens[idx + 4:]:
                if item in SHELL_SEPARATORS:
                    break
                tail.append(item)
            return tail
    return []


def pip_unpinned_packages(run: str) -> List[str]:
    """Return pip package specs installed without exact version pins."""
    unpinned = []
    for line in run.splitlines():
        tokens = split_shell_tokens(line)
        install_tokens = []
        for idx in range(len(tokens)):
            install_tokens = _pip_install_tokens(tokens, idx)
            if install_tokens:
                break
        if not install_tokens:
            continue
        skip_next = False
        for token in install_tokens:
            token = token.strip("'\"")
            if not token or token.startswith("-"):
                if token in ("-r", "--requirement", "-c", "--constraint"):
                    skip_next = True
                continue
            if skip_next:
                skip_next = False
                continue
            if token.startswith(("./", "../", "$", "${{")):
                continue
            if token.endswith((".whl", ".tar.gz", ".zip")) or "://" in token or token.startswith("git+"):
                continue
            if "==" not in token and "===" not in token:
                unpinned.append(token)
    return unpinned
