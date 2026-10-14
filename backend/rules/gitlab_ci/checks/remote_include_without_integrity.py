"""``include: remote`` without an ``integrity`` hash.

The URL's content can change at any time without a commit in this repository,
and every pipeline runs whatever it currently returns.
"""
from rules.gitlab_ci.helpers.pipeline import iter_includes
from rules.registry import Rule

RULE = Rule(
    id="remote_include_without_integrity",
    severity="high",
    category="Supply Chain",
    locate=["remote", "http"],
)


@RULE.pipeline_check
def check(pipeline):
    return [
        RULE.issue(
            f"Remote include '{include['remote']}' has no integrity hash, so its content can change without notice.",
            remote=include["remote"],
            evidence={"remote": include["remote"]},
            recommendation="Add integrity: sha256-<base64 digest> (GitLab 17.9+) so the pipeline fails if the file changes, or copy the file into a project you control and include it by commit SHA.",
        )
        for include in iter_includes(pipeline)
        if isinstance(include.get("remote"), str) and not include.get("integrity")
    ]
