from rules.github_actions.checks.unpinnable_docker_image import check


def _docker(image):
    return {"runs": {"using": "docker", "image": image}}


def test_flags_registry_tag():
    issues = check(_docker("docker://node:18"), "test/docker-action@v1")
    assert len(issues) == 1 and issues[0]["type"] == "unpinnable_docker_image"


def test_reports_tag_and_defaults_to_latest():
    assert check(_docker("docker://alpine:3.18"), "o/r@v1")[0]["evidence"]["tag"] == "3.18"
    assert check(_docker("docker://alpine"), "o/r@v1")[0]["evidence"]["tag"] == "latest"


def test_ignores_digest_and_dockerfile_images():
    assert check(_docker("docker://alpine@sha256:" + "a" * 64), "o/r@v1") == []
    assert check(_docker("Dockerfile"), "o/r@v1") == []
