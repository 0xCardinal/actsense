"""Tests for WorkflowParser.extract_container_images."""
from workflow_parser import WorkflowParser


parser = WorkflowParser()


class TestExtractContainerImages:
    """Tests for WorkflowParser.extract_container_images."""

    def test_job_container_string(self):
        workflow = {
            "jobs": {
                "build": {
                    "runs-on": "ubuntu-latest",
                    "container": "node:20",
                    "steps": [{"run": "node -v"}],
                }
            }
        }
        images = parser.extract_container_images(workflow)
        assert len(images) == 1
        assert images[0]["image"] == "node:20"
        assert images[0]["source"] == "container"
        assert images[0]["job"] == "build"

    def test_job_container_dict(self):
        workflow = {
            "jobs": {
                "test": {
                    "runs-on": "ubuntu-latest",
                    "container": {"image": "python:3.12-slim", "env": {"FOO": "bar"}},
                    "steps": [],
                }
            }
        }
        images = parser.extract_container_images(workflow)
        assert len(images) == 1
        assert images[0]["image"] == "python:3.12-slim"

    def test_service_images(self):
        workflow = {
            "jobs": {
                "integration": {
                    "runs-on": "ubuntu-latest",
                    "services": {
                        "db": {"image": "postgres:15"},
                        "cache": {"image": "redis:7"},
                    },
                    "steps": [],
                }
            }
        }
        images = parser.extract_container_images(workflow)
        assert len(images) == 2
        image_names = {i["image"] for i in images}
        assert image_names == {"postgres:15", "redis:7"}
        assert all(i["source"] == "service" for i in images)

    def test_mixed_container_and_services(self):
        workflow = {
            "jobs": {
                "build": {
                    "runs-on": "ubuntu-latest",
                    "container": "node:20",
                    "services": {
                        "db": {"image": "postgres:15"},
                    },
                    "steps": [],
                }
            }
        }
        images = parser.extract_container_images(workflow)
        assert len(images) == 2

    def test_no_containers(self):
        workflow = {
            "jobs": {
                "build": {
                    "runs-on": "ubuntu-latest",
                    "steps": [{"run": "echo hi"}],
                }
            }
        }
        images = parser.extract_container_images(workflow)
        assert len(images) == 0

    def test_empty_workflow(self):
        assert parser.extract_container_images({}) == []
        assert parser.extract_container_images({"jobs": {}}) == []
