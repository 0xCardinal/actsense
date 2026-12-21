"""Free-form string inputs without ``options`` or ``regex``.

Any text the caller supplies is accepted, so an input meant to name an
environment or a version can carry shell syntax or an unexpected target.
"""
from rules.registry import Rule

RULE = Rule(
    id="unvalidated_pipeline_input",
    severity="medium",
    category="Workflow & Triggers",
    locate=["inputs:"],
)


@RULE.pipeline_check
def check(pipeline):
    spec = pipeline.get("spec") if isinstance(pipeline, dict) else None
    inputs = spec.get("inputs") if isinstance(spec, dict) else None
    issues = []
    for name, definition in (inputs.items() if isinstance(inputs, dict) else []):
        definition = definition if isinstance(definition, dict) else {}
        if definition.get("type", "string") == "string" and "options" not in definition and "regex" not in definition:
            issues.append(RULE.issue(
                f"Input '{name}' accepts any string. Callers can pass values the pipeline does not expect.",
                input=name,
                evidence={"input": name},
                recommendation="Constrain the input with options: (a fixed list) or regex:, or give it a stricter type (boolean, number).",
            ))
    return issues
