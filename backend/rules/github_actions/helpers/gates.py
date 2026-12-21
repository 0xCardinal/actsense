"""Find the conditions that keep outsiders from reaching a job or step.

A ``pull_request_target`` job that checks out fork code is only exploitable
if a fork can reach it. Reviewers dismiss findings behind conditions like
``github.event.pull_request.head.repo.full_name == github.repository`` or an
``author_association`` check, so an auditor that ignores them buries the real
attack paths under ones nobody can use.

Each gate has a strength:

* ``strong``: outsiders cannot pass it (same-repository checks, membership
  checks, merged-only runs, workflow_run limited to trusted events).
* ``weak``: a maintainer has to act first, but the attacker can still get
  through (a label that stays on the pull request when they push again, an
  environment whose approval rules cannot be seen from the workflow).
* ``none``: looks like a gate but is not one (``github.actor``, which an
  attacker can influence; see spoofable_actor_condition).

A condition joined with ``||`` is only credited when every branch is a gate,
which this matcher cannot tell, so ``||`` conditions get no strong credit.
"""
import re
from typing import Any, Dict, List, Optional

from rules.github_actions.helpers.workflow import iter_jobs

STRONG, WEAK, NONE = "strong", "weak", "none"

# (gate type, strength, pattern, note). Patterns look for the *positive* form only.
_PATTERNS = [
    ("same_repository", STRONG, re.compile(
        r'(?:head\.repo\.full_name|head_repository\.full_name)\s*==\s*github\.repository\b|'
        r'github\.repository\s*==\s*github\.event\.(?:pull_request\.head\.repo|workflow_run\.head_repository)\.full_name|'
        r'head\.repo\.fork\s*==\s*false|!\s*github\.event\.pull_request\.head\.repo\.fork\b|'
        r'head\.repo\.id\s*==\s*github\.event\.pull_request\.base\.repo\.id', re.I),
     "Only runs for branches of this repository, not forks."),
    ("author_association", STRONG, re.compile(
        r'^(?!.*author_association\s*!=)(?!.*!\s*contains\s*\(.*author_association)'
        r'(?=.*author_association)(?=.*\b(?:OWNER|MEMBER|COLLABORATOR)\b)', re.I | re.S),
     "Only runs when the author is an owner, member or collaborator."),
    ("merged_only", STRONG, re.compile(r'pull_request\.merged\s*==\s*true|pull_request\.merged\s*(?:&&|$)', re.I),
     "Only runs after the pull request is merged, on reviewed code."),
    ("trusted_workflow_run", STRONG, re.compile(
        r"workflow_run\.event\s*==\s*'(?:push|schedule|workflow_dispatch|release|merge_group)'|"
        r"workflow_run\.event\s*!=\s*'pull_request(?:_target)?'", re.I),
     "Only runs after workflow runs that outsiders cannot start."),
    ("label", WEAK, re.compile(
        r'contains\s*\(\s*github\.event\.pull_request\.labels|github\.event\.label\.name\s*==', re.I),
     "A maintainer has to add a label, but it stays when the author pushes new commits."),
    ("actor", NONE, re.compile(r'github\.(?:actor|triggering_actor)\b', re.I),
     "github.actor can be influenced by an attacker and is not a trust boundary."),
]


def _conditions_gates(condition: Any, where: str) -> List[Dict[str, str]]:
    if not isinstance(condition, str) or not condition.strip():
        return []
    has_or = "||" in condition
    gates = []
    for gate_type, strength, pattern, note in _PATTERNS:
        if pattern.search(condition):
            if has_or and strength == STRONG:
                strength, note = WEAK, note + " Joined with ||, so another branch may let outsiders through."
            gates.append({"type": gate_type, "strength": strength, "where": where,
                          "condition": " ".join(condition.split())[:200], "note": note})
    return gates


def _environment_gate(job: Dict[str, Any]) -> Optional[Dict[str, str]]:
    environment = job.get("environment")
    if not environment:
        return None
    name = environment.get("name") if isinstance(environment, dict) else environment
    return {"type": "environment", "strength": WEAK, "where": "job", "condition": f"environment: {name}",
            "note": "The environment can require reviewer approval; check its protection rules in the repository settings."}


def _find_step(job: Dict[str, Any], step_name: Optional[str]) -> Optional[Dict[str, Any]]:
    if not step_name or step_name == "unnamed":
        return None  # several steps can be unnamed; do not borrow another step's condition
    for step in job.get("steps", []) or []:
        if isinstance(step, dict) and step.get("name", "unnamed") == step_name:
            return step
    return None


def gates_for(workflow: Dict[str, Any], job_name: Optional[str], step_name: Optional[str] = None) -> List[Dict[str, str]]:
    """The gates in front of a job (its ``if:`` and ``environment:``) and, when named, one of its steps.

    Jobs a gated job ``needs`` do not gate it, so only its own conditions count.
    """
    if not job_name:
        return []
    job = dict(iter_jobs(workflow)).get(job_name)
    if not isinstance(job, dict):
        return []
    gates = _conditions_gates(job.get("if"), "job")
    environment = _environment_gate(job)
    if environment:
        gates.append(environment)
    step = _find_step(job, step_name)
    if step:
        gates += _conditions_gates(step.get("if"), "step")
    return gates


def strongest(gates: List[Dict[str, str]]) -> str:
    strengths = {g["strength"] for g in gates}
    return STRONG if STRONG in strengths else WEAK if WEAK in strengths else NONE
