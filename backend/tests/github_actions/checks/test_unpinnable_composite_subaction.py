from rules.github_actions.checks.unpinnable_composite_subaction import check


def _composite(*uses):
    return {"runs": {"using": "composite", "steps": [{"uses": u} for u in uses]}}


def test_flags_tag_and_branch_subactions(workflow_with_unpinnable_composite):
    issues = check(workflow_with_unpinnable_composite, "test/composite-action@v1")
    assert issues and all(i["type"] == "unpinnable_composite_subaction" for i in issues)


def test_reports_each_unpinned_subaction():
    issues = check(_composite("actions/checkout@v4", "org/tool@main"), "o/r@v1")
    assert [i["subaction"] for i in issues] == ["actions/checkout@v4", "org/tool@main"]


def test_ignores_sha_pinned_and_local_subactions():
    assert check(_composite("actions/checkout@" + "a" * 40, "./local"), "o/r@v1") == []


def test_ignores_non_composite_actions():
    assert check({"runs": {"using": "node20"}}, "o/r@v1") == []
