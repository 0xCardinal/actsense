"""``include: remote`` over plain HTTP.

Anyone on the network path can replace the configuration in transit and run
their own jobs in the pipeline.
"""
from rules.gitlab_ci.helpers.pipeline import iter_includes
from rules.registry import Rule

RULE = Rule(
    id="insecure_remote_include",
    severity="high",
    category="Supply Chain",
    locate=["http://"],
)


@RULE.pipeline_check
def check(pipeline):
    return [
        RULE.issue(
            f"Remote include '{include['remote']}' is fetched over plain HTTP.",
            remote=include["remote"],
            evidence={"remote": include["remote"]},
            recommendation="Fetch it over HTTPS with an integrity hash, or move the file into a project you control and include it by commit SHA.",
        )
        for include in iter_includes(pipeline)
        if isinstance(include.get("remote"), str) and include["remote"].lower().startswith("http://")
    ]
