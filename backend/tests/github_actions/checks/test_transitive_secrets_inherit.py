from rules.github_actions.checks.transitive_secrets_inherit import check


def _entry(path, jobs):
    return {"workflow_name": path.rsplit("/", 1)[-1], "workflow_path": path, "actions": [], "workflow": {"jobs": jobs}}


def test_flags_local_chain_ending_in_another_repository():
    entries = [
        _entry(".github/workflows/ci.yml", {"call": {"uses": "./.github/workflows/build.yml", "secrets": "inherit"}}),
        _entry(".github/workflows/build.yml", {"deploy": {"uses": "acme/shared/.github/workflows/deploy.yml@v1", "secrets": "inherit"}}),
    ]
    issues = check(entries)
    assert [(i["type"], i["severity"]) for i in issues] == [("transitive_secrets_inherit", "high")]
    assert issues[0]["evidence"]["chain"] == [
        ".github/workflows/ci.yml:call -> ./.github/workflows/build.yml",
        ".github/workflows/build.yml:deploy -> acme/shared/.github/workflows/deploy.yml@v1",
    ]


def test_local_only_chain_is_medium_and_cycles_terminate():
    entries = [
        _entry(".github/workflows/a.yml", {"x": {"uses": "./.github/workflows/b.yml", "secrets": "inherit"}}),
        _entry(".github/workflows/b.yml", {"y": {"uses": "./.github/workflows/a.yml", "secrets": "inherit"}}),
    ]
    assert {i["severity"] for i in check(entries)} == {"medium"}


def test_ignores_single_hop_and_explicit_secrets():
    entries = [
        _entry(".github/workflows/ci.yml", {"call": {"uses": "./.github/workflows/build.yml", "secrets": "inherit"}}),
        _entry(".github/workflows/build.yml", {"deploy": {
            "uses": "acme/shared/.github/workflows/d.yml@v1", "secrets": {"TOKEN": "${{ secrets.TOKEN }}"}}}),
    ]
    assert check(entries) == []
    assert check([]) == [] and check(None) == []
