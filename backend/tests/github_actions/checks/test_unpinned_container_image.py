from rules.github_actions.checks.unpinned_container_image import check


def test_unpinned_container_detected():
    workflow = {
        "jobs": {
            "build": {
                "runs-on": "ubuntu-latest",
                "container": "node:20",
                "steps": [],
            }
        }
    }
    issues = check(workflow)
    matching = [i for i in issues if i["type"] == "unpinned_container_image"]
    assert len(matching) == 1
    assert matching[0]["severity"] == "medium"
    assert "node:20" in matching[0]["message"]
    assert "actsense.dev/vulnerabilities/unpinned_container_image" in matching[0]["evidence"]["vulnerability"]


def test_unpinned_service_detected():
    workflow = {
        "jobs": {
            "test": {
                "runs-on": "ubuntu-latest",
                "services": {
                    "db": {"image": "postgres:latest"},
                },
                "steps": [],
            }
        }
    }
    issues = check(workflow)
    matching = [i for i in issues if i["type"] == "unpinned_container_image"]
    assert len(matching) == 1
    assert "postgres:latest" in matching[0]["message"]


def test_unpinned_docker_action_detected():
    workflow = {
        "jobs": {
            "test": {
                "runs-on": "ubuntu-latest",
                "steps": [
                    {"name": "Docker step", "uses": "docker://alpine:latest"},
                ],
            }
        }
    }
    issues = check(workflow)
    matching = [i for i in issues if i["type"] == "unpinned_container_image"]
    assert len(matching) == 1
    assert matching[0]["evidence"]["source"] == "docker_action"
    assert matching[0]["evidence"]["image"] == "docker://alpine:latest"


def test_pinned_docker_action_no_issue():
    workflow = {
        "jobs": {
            "test": {
                "runs-on": "ubuntu-latest",
                "steps": [
                    {
                        "uses": "docker://alpine@sha256:a5e0ed056baaa3b684d4c5ef4b0cda0d138398c6a3f2a4b0a1d2e3f4a5b6c7d8"
                    },
                ],
            }
        }
    }
    issues = check(workflow)
    assert len([i for i in issues if i["type"] == "unpinned_container_image"]) == 0


def test_pinned_container_no_issue():
    workflow = {
        "jobs": {
            "build": {
                "runs-on": "ubuntu-latest",
                "container": "node@sha256:a5e0ed056baaa3b684d4c5ef4b0cda0d138398c6a3f2a4b0a1d2e3f4a5b6c7d8",
                "steps": [],
            }
        }
    }
    issues = check(workflow)
    assert len([i for i in issues if i["type"] == "unpinned_container_image"]) == 0


def test_expression_image_skipped():
    workflow = {
        "jobs": {
            "build": {
                "runs-on": "ubuntu-latest",
                "container": "${{ inputs.image }}",
                "steps": [],
            }
        }
    }
    issues = check(workflow)
    assert len([i for i in issues if i["type"] == "unpinned_container_image"]) == 0


def test_multiple_unpinned():
    workflow = {
        "jobs": {
            "build": {
                "runs-on": "ubuntu-latest",
                "container": {"image": "node:20"},
                "services": {
                    "db": {"image": "postgres:15"},
                    "cache": {"image": "redis:7"},
                },
                "steps": [],
            }
        }
    }
    issues = check(workflow)
    matching = [i for i in issues if i["type"] == "unpinned_container_image"]
    assert len(matching) == 3


def test_no_jobs():
    assert check({}) == []
    assert check({"jobs": {}}) == []
