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
    assert 24 not in roles and 5 not in roles  # another job's secret; workflow permissions are replaced by the job's


def test_falls_back_to_workflow_permissions_and_handles_missing_input():
    roles = _roles({"job": "other", "line_number": 24})
    assert roles[5] == roles[6] == "permissions" and roles[24] == "finding"
    assert involved_lines({"job": "build"}, None) == []
    assert all(r["role"] == "trigger" for r in involved_lines({}, "on: push\njobs: {}\n"))
