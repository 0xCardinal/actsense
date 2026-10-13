"""Actions and Docker images referenced without a version, by branch, or by a mutable tag.

Docker images are pinned only by ``@sha256:`` digest. Version tags and commit
SHAs count as pinned here; no_hash_pinning reports tags separately.
"""
import re

from rules.registry import Rule

RULE = Rule(
    id="unpinned_version",
    severity="high",
    category="Action Pinning & Immutability",
)


def _issue(action_ref, message, reference_type, ref=None):
    evidence = {"action_reference": action_ref, "reference_type": reference_type}
    if ref is not None:
        evidence["reference_value"] = ref
    return RULE.issue(message, action=action_ref, evidence=evidence)


@RULE.action_check
def check(action_ref):
    if action_ref.startswith("docker://"):
        if "@sha256:" in action_ref:
            return []
        return [_issue(action_ref, f"Docker image '{action_ref}' is referenced by a mutable tag instead of an immutable @sha256 digest.", "docker_tag")]

    if "@" not in action_ref:
        return [_issue(action_ref, f"Action '{action_ref}' is missing version/tag/SHA pinning. This is a critical security vulnerability.", "missing")]
    ref = action_ref.rsplit("@", 1)[1]

    if not ref.startswith("v") and len(ref) < 7 and not re.match(r'^[a-f0-9]+$', ref):
        return [_issue(action_ref, f"Action '{action_ref}' uses branch reference '{ref}' instead of a pinned version. Branch references are mutable and pose a security risk.", "branch", ref)]
    if len(ref) >= 7 and re.match(r'^[a-f0-9]+$', ref):
        return []  # Pinned with SHA.
    if ref.startswith("v") or re.match(r'^\d+\.\d+', ref):
        return []  # Pinned with a version tag.
    return [_issue(action_ref, f"Action '{action_ref}' uses unrecognized or potentially unpinned reference '{ref}'. This may be a security risk.", "unrecognized", ref)]
