"""Optional action inputs that take a secret, with no safe default.

If callers omit the input, the action may silently fall back to weaker or no
authentication. An optional token defaulting to ``github.token`` is the
standard, safe pattern and is not reported.
"""
from rules.registry import Rule

RULE = Rule(
    id="optional_secret_input",
    severity="low",
    category="Secrets & Credentials",
)


@RULE.action_check
def check(action_yml, action_ref):
    inputs = action_yml.get("inputs", {}) if isinstance(action_yml, dict) else {}
    issues = []
    for input_name, input_def in (inputs.items() if isinstance(inputs, dict) else []):
        if not isinstance(input_def, dict):
            continue
        description = str(input_def.get("description", "")).lower()
        if not any(word in description for word in ("secret", "password", "token")):
            continue
        if not input_def.get("required", False) and "github.token" not in str(input_def.get("default", "")):
            issues.append(RULE.issue(
                f"Action has optional secret input '{input_name}'. If callers omit it the action may silently fall back to weaker or no authentication.",
                action=action_ref,
                evidence={"action": action_ref, "input": input_name},
            ))
    return issues
