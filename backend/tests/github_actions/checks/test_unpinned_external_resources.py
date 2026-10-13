from rules.github_actions.checks.unpinned_external_resources import check


def _composite(run):
    return {"runs": {"using": "composite", "steps": [{"run": run, "shell": "bash"}]}}


def test_flags_download_without_checksum():
    issues = check(_composite("curl -O https://example.com/tool.tar.gz"), "o/r@v1")
    assert len(issues) == 1 and issues[0]["action"] == "o/r@v1"


def test_ignores_verified_download():
    assert check(_composite("curl -O https://example.com/t.tgz && sha256sum -c t.sha256"), "o/r@v1") == []


def test_ignores_non_composite_actions():
    assert check({"runs": {"using": "node20"}}, "o/r@v1") == []
