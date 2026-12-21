"""Secret-looking variables set to a literal value in ``.gitlab-ci.yml``.

The file is versioned repository content, readable by everyone with access to
the project, and is not masked in job logs.
"""
import re

from rules.gitlab_ci.helpers.pipeline import iter_variable_blocks
from rules.gitlab_ci.helpers.secrets import is_secret_name
from rules.registry import Rule

RULE = Rule(
    id="secret_in_ci_variables",
    severity="high",
    category="Secrets & Identity",
)

PLACEHOLDER = re.compile(r'^(|changeme|change-me|placeholder|xxx+|\*+|<.*>|dummy|example|test|none|null|true|false)$', re.IGNORECASE)


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, variables in iter_variable_blocks(pipeline):
        for name, value in variables.items():
            value = value.strip()
            if is_secret_name(name) and "$" not in value and len(value) >= 6 and not PLACEHOLDER.match(value):
                issues.append(RULE.issue(
                    f"{'Job ' + repr(job_name) if job_name else 'The pipeline'} sets secret variable {name} to a literal value in the CI configuration.",
                    job=job_name,
                    variable=name,
                    evidence={"job": job_name, "variable": name},
                    recommendation="Remove the value from the file, rotate it, and define the variable in the project's CI/CD settings as masked and protected (or fetch it from a secrets manager).",
                ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    from rules.common.lines import find_line_number
    return find_line_number(content, f"{issue['variable']}:", issue.get("job"))
