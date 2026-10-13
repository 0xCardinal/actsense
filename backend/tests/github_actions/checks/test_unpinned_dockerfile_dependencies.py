from rules.github_actions.checks.unpinned_dockerfile_dependencies import check

ACTION = {"runs": {"using": "docker", "image": "Dockerfile"}}


def test_flags_unpinned_pip_install():
    issues = check(ACTION, "o/r@v1", "FROM python:3\nRUN pip install requests\n")
    assert len(issues) == 1 and issues[0]["type"] == "unpinned_dockerfile_dependencies"


def test_joins_line_continuations():
    assert len(check(ACTION, "o/r@v1", "RUN pip install \\\n    requests\n")) == 1


def test_ignores_pinned_packages_and_registry_images():
    assert check(ACTION, "o/r@v1", "RUN pip install requests==2.32.3\n") == []
    assert check({"runs": {"using": "docker", "image": "docker://alpine:3"}}, "o/r@v1", "RUN pip install x") == []
