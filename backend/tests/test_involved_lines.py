from involved_lines import involved_lines

WORKFLOW = """name: PR
on:
  pull_request_target:
    types: [opened]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    if: github.event.pull_request.head.repo.full_name == github.repository
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: npm publish
        env:
          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}
  other:
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ secrets.OTHER }}
"""


def _roles(issue):
    return {item["line"]: item["role"] for item in involved_lines(issue, WORKFLOW)}


def test_marks_trigger_condition_finding_permissions_and_secrets_of_the_job():
    roles = _roles({"job": "build", "line_number": 14})
    assert roles[2] == roles[3] == roles[4] == "trigger"
    assert roles[10] == "condition"
    assert roles[14] == "finding"
    assert roles[11] == roles[12] == "permissions"
    assert roles[19] == "secret"
    assert 23 not in roles and 5 not in roles  # another job's secret; workflow permissions are replaced by the job's


def test_falls_back_to_workflow_permissions_and_handles_missing_input():
    roles = _roles({"job": "other", "line_number": 23})
    assert roles[5] == roles[6] == "permissions" and roles[23] == "finding"
    assert involved_lines({"job": "build"}, None) == []
    assert all(r["role"] == "trigger" for r in involved_lines({}, "on: push\njobs: {}\n"))


def test_notes_explain_each_block_once():
    issue = {"job": "build", "line_number": 14, "message": "Checks out pull request code. More detail here.",
             "gates": [{"strength": "strong", "note": "Only runs for branches of this repository, not forks."}],
             "exploit_path": {"triggers": ["pull_request_target"], "write_scopes": ["contents"], "secrets": ["NPM_TOKEN"]}}
    items = involved_lines(issue, WORKFLOW)
    notes = {i["line"]: i.get("note") for i in items if i.get("note")}
    assert set(notes) == {4, 10, 12, 14, 19}  # last line of each block
    assert "pull_request_target" in notes[4]
    assert notes[10].startswith("Strong gate:")
    assert notes[14] == "Checks out pull request code."
    assert "contents" in notes[12] and notes[19] == "NPM_TOKEN is available to this job."


def test_blank_lines_after_a_block_are_not_marked():
    content = "on: push\npermissions:\n  contents: read\n\njobs:\n  b:\n    steps: []\n"
    lines = [i["line"] for i in involved_lines({"job": "b", "line_number": 7}, content)]
    assert 4 not in lines and lines[:3] == [1, 2, 3]
