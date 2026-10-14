"""Scripts that write credentials to the job log.

Masking only hides exact matches of masked variables; tokens, kubeconfigs and
environment dumps printed by a script end up in logs that many people can read.
"""
import re

from rules.gitlab_ci.helpers.pipeline import iter_jobs, job_script
from rules.gitlab_ci.helpers.secrets import is_secret_name, referenced_variables
from rules.common.lines import find_line_in_block
from rules.registry import Rule

RULE = Rule(
    id="secret_printed_to_log",
    severity="high",
    category="Secrets & Identity",
    locate=["echo", "printenv", "cat", "script"],
)

PRINTING = re.compile(r'^\s*(echo|printf)\b')
ENV_DUMP = re.compile(r'^\s*(printenv|env|export\s+-p|set)\s*(\||$)')
KUBECONFIG_DUMP = re.compile(r'\bcat\s+["\']?\$\{?KUBECONFIG\b|\bkubectl\s+config\s+view\b.*--raw')


def _printed_secrets(line: str):
    if ENV_DUMP.search(line):
        return ["all environment variables"]
    if KUBECONFIG_DUMP.search(line):
        return ["KUBECONFIG"]
    if PRINTING.search(line) and ">" not in line and "|" not in line:
        return sorted({name for name in referenced_variables(line) if is_secret_name(name)})
    return []


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        printed = sorted({name for line in job_script(job) for name in _printed_secrets(line)})
        if printed:
            issues.append(RULE.issue(
                f"Job '{job_name}' prints {', '.join(printed)} to the job log.",
                job=job_name,
                evidence={"job": job_name, "printed": printed},
                recommendation="Do not echo credentials or dump the environment. Pass secrets to tools through files or stdin, and treat any value that reached a log as leaked: rotate it.",
            ))
    return issues


@RULE.line_finder
def find_line(issue, content):
    for name in issue["evidence"]["printed"]:
        term = "env" if name == "all environment variables" else name
        line = find_line_in_block(content, issue["job"], term)
        if line and term.lower() in content.split("\n")[line - 1].lower():
            return line
    return find_line_in_block(content, issue["job"], issue["job"])
