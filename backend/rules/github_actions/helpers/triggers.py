"""Which triggers let an outsider start a run, and when a job runs their code.

A job is dangerous when two things meet: an event an outside contributor can
fire, and a privilege they should not have (secrets, a write token, the base
repository's cache). ``pull_request`` from a fork runs with neither, so it is
untrusted but unprivileged; ``pull_request_target`` and ``workflow_run`` run
with both.
"""
from typing import Any, Dict, List, Optional, Set

from rules.github_actions.helpers.workflow import on_events

# Events whose payload (titles, bodies, branch names, comments) an outsider writes.
UNTRUSTED_EVENTS = {
    "pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment",
    "issues", "issue_comment", "discussion", "discussion_comment", "workflow_run", "fork", "watch",
}

# Untrusted events that still run with the base repository's secrets and token.
PRIVILEGED_UNTRUSTED_EVENTS = {
    "pull_request_target", "workflow_run", "issues", "issue_comment",
    "pull_request_review_comment", "discussion", "discussion_comment",
}

# Events whose run checks out code an outsider pushed, when the workflow asks for it.
CODE_CHECKOUT_EVENTS = ("pull_request_target", "workflow_run", "issue_comment")

# Expressions that make actions/checkout fetch the pull request's own code.
PR_HEAD_REF_MARKERS = (
    "pull_request.head",          # .sha / .ref / .repo.full_name
    "github.head_ref",
    "refs/pull/",                 # refs/pull/<n>/merge|head
    "pull_request.number",
    "github.event.number",
    "github.event.issue.number",  # issue_comment on a PR: refs/pull/<n>/head
    "merge_commit_sha",
    "workflow_run.head_sha",
    "workflow_run.head_branch",
    "workflow_run.head_repository",
)


def untrusted_events(workflow: Dict[str, Any]) -> Set[str]:
    return set(on_events(workflow)) & UNTRUSTED_EVENTS


def privileged_untrusted_events(workflow: Dict[str, Any]) -> Set[str]:
    return set(on_events(workflow)) & PRIVILEGED_UNTRUSTED_EVENTS


def checkout_targets_untrusted_code(with_params: Any) -> bool:
    """True when a checkout step's ref/repository points at PR (fork) code."""
    if not isinstance(with_params, dict):
        return False
    for key in ("ref", "repository"):
        value = str(with_params.get(key, "") or "").lower()
        if any(marker in value for marker in PR_HEAD_REF_MARKERS):
            return True
    return False


def is_checkout(step: Dict[str, Any]) -> bool:
    return "actions/checkout" in str(step.get("uses", "")).lower()


def untrusted_checkout_index(job: Dict[str, Any]) -> Optional[int]:
    """Index of the first step that checks out pull request code, or None.

    ``gh pr checkout`` and ``git fetch origin pull/<n>/head`` in a ``run:`` step
    count as well as ``actions/checkout`` with a PR ref.
    """
    for index, step in enumerate(job.get("steps", []) or []):
        if not isinstance(step, dict):
            continue
        if is_checkout(step) and checkout_targets_untrusted_code(step.get("with")):
            return index
        run = step.get("run")
        if isinstance(run, str) and ("gh pr checkout" in run or "pull/" in run and "git fetch" in run):
            return index
    return None


def runs_untrusted_code(workflow: Dict[str, Any], job: Dict[str, Any]) -> List[str]:
    """The privileged events under which this job checks out pull request code (empty when it does not)."""
    if untrusted_checkout_index(job) is None:
        return []
    return sorted(set(on_events(workflow)) & set(CODE_CHECKOUT_EVENTS))


def steps_after_untrusted_checkout(job: Dict[str, Any]):
    """Yield the steps that run after the job checks out pull request code."""
    index = untrusted_checkout_index(job)
    if index is None:
        return
    for step in (job.get("steps", []) or [])[index + 1:]:
        if isinstance(step, dict):
            yield step
