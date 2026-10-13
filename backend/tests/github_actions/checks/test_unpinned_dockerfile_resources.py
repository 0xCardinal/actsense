from rules.github_actions.checks.unpinned_dockerfile_resources import check

ACTION = {"runs": {"using": "docker", "image": "Dockerfile"}}


def test_flags_download_without_checksum():
    issues = check(ACTION, "o/r@v1", "RUN curl -o tool https://example.com/tool\n")
    assert len(issues) == 1 and issues[0]["type"] == "unpinned_dockerfile_resources"


def test_ignores_download_with_checksum():
    dockerfile = "RUN curl -o tool https://example.com/tool && echo \"abc  tool\" | sha256sum -c\n"
    assert check(ACTION, "o/r@v1", dockerfile) == []


def test_ignores_missing_dockerfile_content():
    assert check(ACTION, "o/r@v1", None) == []
