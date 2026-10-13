from rules.github_actions.checks.excessive_write_permissions import check


def test_flags_read_only_job_with_workflow_write_all():
    wf = {"name": "CI", "on": "push", "permissions": "write-all",
          "jobs": {"test": {"runs-on": "ubuntu-latest", "steps": [{"run": "x"}]}}}
    issues = check(wf)
    assert len(issues) == 1
    assert issues[0]["type"] == "excessive_write_permissions"
    assert issues[0]["evidence"]["scope"] == "workflow"


def test_job_level_permissions_override_workflow():
    wf = {"on": "push", "permissions": "write-all",
          "jobs": {"test": {"runs-on": "ubuntu-latest", "permissions": {"contents": "read"}, "steps": []}}}
    assert check(wf) == []


def test_ignores_jobs_that_write():
    wf = {"on": "push", "permissions": {"contents": "write"},
          "jobs": {"test-and-release": {"runs-on": "ubuntu-latest", "steps": []}}}
    assert check(wf) == []
