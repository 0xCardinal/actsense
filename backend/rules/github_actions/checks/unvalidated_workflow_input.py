"""Optional free-form inputs that reach a shell command without validation.

Covers reusable-workflow (workflow_call) and workflow_dispatch inputs. The
injection sink itself is reported by code_injection_via_input.
"""
from rules.github_actions.helpers.workflow import event_inputs, input_used_in_run_command
from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="unvalidated_workflow_input",
    severity="medium",
    category="Workflow Security",
)


def _optional_string_inputs(workflow, event):
    for input_name, input_def in event_inputs(workflow, event).items():
        if (isinstance(input_def, dict)
                and input_def.get("type", "string" if event == "workflow_dispatch" else None) == "string"
                and not input_def.get("required", False)
                and input_used_in_run_command(workflow, input_name)):
            yield input_name


@RULE.check
def check(workflow):
    issues = []
    # Optional free-form inputs on a reusable workflow are a hygiene concern, not
    # an exploit on their own: callers are workflows in repositories that chose
    # to call this one.
    for input_name in _optional_string_inputs(workflow, "workflow_call"):
        issues.append(RULE.issue(
            f"Reusable workflow input '{input_name}' is optional, free-form, and interpolated into a shell command. Validate it before use.",
            input=input_name,
            evidence={"input": input_name},
        ))
    for input_name in _optional_string_inputs(workflow, "workflow_dispatch"):
        issues.append(RULE.issue(
            f"Workflow_dispatch input '{input_name}' may be used without validation. Optional inputs should be validated to prevent security issues.",
            input=input_name,
            evidence={"input": input_name},
        ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    if issue["message"].startswith("Workflow_dispatch"):
        return find_line_number(content, "workflow_dispatch", issue.get("input", ""))
    return None
