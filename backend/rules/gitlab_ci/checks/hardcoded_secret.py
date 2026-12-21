"""Credentials with a recognisable token format written into the configuration.

Anyone who can read the repository, or its history, can use them, including
GitLab trigger and deploy tokens and private keys.
"""
from rules.common.lines import find_line_number
from rules.gitlab_ci.helpers.secrets import TOKEN_FORMATS
from rules.registry import Rule

RULE = Rule(
    id="hardcoded_secret",
    severity="critical",
    category="Secrets & Identity",
)


def _strings(value, path=""):
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(v, f"{path}.{k}" if path else str(k))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _strings(v, f"{path}[{i}]")


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for path, text in _strings(pipeline):
        for pattern, kind in TOKEN_FORMATS:
            match = pattern.search(text)
            if match:
                issues.append(RULE.issue(
                    f"A {kind} is written into the CI configuration at {path}.",
                    path=path,
                    evidence={"location": path, "credential_type": kind, "match_prefix": match.group(0)[:8]},
                    recommendation="Revoke the credential now, remove it from the file (and from history if possible), and store a replacement as a masked, protected CI/CD variable or in an external secrets manager.",
                ))
                break
    return issues


@RULE.line_finder
def find_line(issue, content):
    return find_line_number(content, issue["evidence"]["match_prefix"])
