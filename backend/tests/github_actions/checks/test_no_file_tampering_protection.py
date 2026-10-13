from rules.github_actions.checks.no_file_tampering_protection import check


def _wf(job_name, run):
    return {"on": ["push"], "jobs": {job_name: {"runs-on": "ubuntu-latest", "steps": [{"run": run}]}}}


def test_flags_in_place_edit_in_build_job():
    issues = check(_wf("build", "sed -i 's/old/new/g' src/app.js"))
    assert len(issues) == 1
    assert issues[0]["type"] == "no_file_tampering_protection"


def test_flags_sudo_rm_rf_in_release_job():
    assert len(check(_wf("release", "sudo rm -rf dist"))) == 1


def test_ignores_non_build_jobs():
    assert check(_wf("lint", "sed -i 's/a/b/' file")) == []


def test_ignores_read_only_commands():
    assert check(_wf("build", "cat file && sed 's/a/b/' file")) == []
