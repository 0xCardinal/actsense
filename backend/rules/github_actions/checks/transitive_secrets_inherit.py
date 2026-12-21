"""``secrets: inherit`` passed on through a chain of reusable workflows.

Each ``secrets: inherit`` hands the called workflow every secret its caller
has. When the called workflow inherits them on to another, every secret of
the top-level repository reaches a workflow its authors never reviewed, and
possibly one in another repository. One call looks harmless on its own; the
chain is what spreads the secrets.
"""
from rules.github_actions.helpers.workflow import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="transitive_secrets_inherit",
    severity="medium",
    severities=("high",),
    category="Secrets & Credentials",
)


def _inherit_calls(workflow):
    """(job_name, uses) for each job that calls a reusable workflow with secrets: inherit."""
    for job_name, job in iter_jobs(workflow or {}):
        uses = job.get("uses")
        secrets = job.get("secrets")
        if isinstance(uses, str) and isinstance(secrets, str) and secrets.strip().lower() == "inherit":
            yield job_name, uses


def _norm(path):
    path = str(path)
    return path[2:] if path.startswith("./") else path


def _local_path(uses):
    """``./.github/workflows/x.yml`` -> ``.github/workflows/x.yml``; None for another repository's workflow."""
    return _norm(uses.split("@")[0]) if uses.startswith("./") else None


@RULE.repository_check
def check(workflow_actions):
    by_path = {}
    for entry in workflow_actions or []:
        if isinstance(entry, dict) and isinstance(entry.get("workflow"), dict) and entry.get("workflow_path"):
            by_path[_norm(entry["workflow_path"])] = entry

    issues = []
    for entry in by_path.values():
        for job_name, uses in _inherit_calls(entry["workflow"]):
            chains = []

            def follow(chain, uses, seen):
                path = _local_path(uses)
                callee = by_path.get(path) if path else None
                if callee is None or path in seen:
                    chains.append(chain)
                    return
                next_calls = list(_inherit_calls(callee["workflow"]))
                if not next_calls:
                    chains.append(chain)
                    return
                for next_job, next_uses in next_calls:
                    follow(chain + [f"{path}:{next_job} -> {next_uses}"], next_uses, seen | {path})

            follow([f"{entry['workflow_path']}:{job_name} -> {uses}"], uses, {_norm(entry["workflow_path"])})
            for chain in chains:
                if len(chain) < 2:
                    continue
                final = chain[-1].rsplit(" -> ", 1)[-1]
                external = not final.startswith("./")
                issues.append(RULE.issue(
                    f"Workflow '{entry['workflow_name']}' passes all its secrets through {len(chain)} reusable workflows with "
                    f"'secrets: inherit', ending at '{final}'" + (", in another repository." if external else "."),
                    severity="high" if external else "medium",
                    workflow=entry["workflow_name"],
                    evidence={"workflow": entry["workflow_name"], "chain": chain, "final_workflow": final,
                              "external": external},
                    recommendation="Break the chain: pass each reusable workflow only the secrets it names under "
                                   "on.workflow_call.secrets, so no workflow receives secrets it was not given explicitly.",
                ))
    return issues
