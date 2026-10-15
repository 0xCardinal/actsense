from related_files import related_files


def _wf(node_id, path, content):
    return {"id": node_id, "label": path.rsplit("/", 1)[-1], "type": "workflow",
            "metadata": {"path": path, "content": content}, "issues": []}


PR = """name: PR build
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: make
      - uses: actions/upload-artifact@v4
        with:
          name: out
"""
DEPLOY = """name: Deploy
on:
  workflow_run:
    workflows: [PR build]
    types: [completed]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
"""
CALLER = """name: CI
on: pull_request_target
jobs:
  call:
    uses: ./.github/workflows/reusable.yml
    secrets: inherit
"""
REUSABLE = """name: Reusable
on:
  workflow_call:
jobs:
  run:
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ secrets.TOKEN }}
      - uses: acme/tool@v1
"""


def _analysis():
    return {"graph": {"nodes": [
        _wf("r:pr.yml", ".github/workflows/pr.yml", PR),
        _wf("r:deploy.yml", ".github/workflows/deploy.yml", DEPLOY),
        _wf("r:ci.yml", ".github/workflows/ci.yml", CALLER),
        _wf("r:reusable.yml", ".github/workflows/reusable.yml", REUSABLE),
        {"id": "acme/tool@v1", "label": "tool", "type": "action", "metadata": {}, "issues": []},
    ]}}


def _node(analysis, node_id):
    return next(n for n in analysis["graph"]["nodes"] if n["id"] == node_id)


def test_workflow_run_links_to_the_workflow_that_triggers_it():
    analysis = _analysis()
    [entry] = related_files(analysis, _node(analysis, "r:deploy.yml"), {"job": "deploy"})
    assert entry["relation"] == "Triggered by" and entry["file"] == ".github/workflows/pr.yml"
    assert "pull_request" in entry["summary"]
    roles = {i["line"]: i["role"] for i in entry["involved"]}
    assert roles[2] == "trigger" and roles[8] == "artifact"


def test_reusable_workflow_links_to_callers_and_callee():
    analysis = _analysis()
    [called_by] = related_files(analysis, _node(analysis, "r:reusable.yml"), {"job": "run"})
    assert called_by["relation"] == "Called by" and "secrets: inherit" in called_by["summary"]
    assert {i["role"] for i in called_by["involved"]} == {"trigger", "link", "secret"}
    [calls] = related_files(analysis, _node(analysis, "r:ci.yml"), {"job": "call"})
    assert calls["relation"] == "Calls" and calls["file"] == ".github/workflows/reusable.yml"


def test_action_findings_link_to_the_workflows_that_use_the_action():
    analysis = _analysis()
    [used_by] = related_files(analysis, _node(analysis, "acme/tool@v1"), {"type": "unpinned_version"})
    assert used_by["relation"] == "Used by" and used_by["involved"][0]["line"] == 9


def test_nothing_to_link():
    analysis = _analysis()
    assert related_files(analysis, _node(analysis, "r:pr.yml"), {"job": "build"}) == []
    assert related_files({"graph": {"nodes": []}}, {"id": "x"}, {}) == []
