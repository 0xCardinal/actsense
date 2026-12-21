"""Secret-looking literal values anywhere in the workflow.

Flags ``key: value`` text with a long token after a secret-looking name, and
long mixed letter/digit values stored under a secret-looking key.
"""
import re

from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="potential_hardcoded_secret",
    severity="critical",
    category="Secrets & Credentials",
)

INLINE_SECRET = re.compile(r'(password|secret|token|key|api[_-]?key)\s*[:=]\s*["\']?[a-zA-Z0-9]{20,}', re.IGNORECASE)
SECRET_KEY_NAME = re.compile(r'(password|secret|token|api[_-]?key|(^|[._-])key$)', re.IGNORECASE)


def _looks_like_secret_value(value: str, path: str) -> bool:
    # A long token under a secret-looking key that mixes letters and digits.
    # Requiring both keeps human-readable values such as a cache key
    # ("linux-node-modules-build-cache") from being reported as credentials.
    return bool(
        len(value) >= 20
        and re.match(r'^[a-zA-Z0-9_\-]{20,}$', value)
        and re.search(r'[0-9]', value)
        and re.search(r'[a-zA-Z]', value)
        and path
        and SECRET_KEY_NAME.search(path)
    )


@RULE.check
def check(workflow):
    issues = []

    def scan(value, path=""):
        if isinstance(value, str):
            if INLINE_SECRET.search(value) or _looks_like_secret_value(value, path):
                issues.append(RULE.issue(
                    f"Potential hardcoded secret found at {path}. This is a critical security vulnerability that could expose sensitive credentials.",
                    path=path,
                    evidence={"location": path},
                ))
        elif isinstance(value, dict):
            for k, v in value.items():
                scan(v, f"{path}.{k}" if path else k)
        elif isinstance(value, list):
            for i, item in enumerate(value):
                scan(item, f"{path}[{i}]" if path else f"[{i}]")

    scan(workflow)
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_line_number(content, issue["path"].split(".")[-1]) if issue.get("path") else None
