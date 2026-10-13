"""Checks that hold for every registered rule, and for the registry itself."""
import re
from pathlib import Path

import pytest

from rules.registry import Rule, all_rules, run_workflow_rules

ROOT = Path(__file__).resolve().parents[4]
DOCS = ROOT / "docs" / "content" / "vulnerabilities"
RULES = all_rules()

MALFORMED_WORKFLOWS = [
    {}, {"jobs": None}, {"jobs": "x"}, {"jobs": {"j": None}},
    {"jobs": {"j": {"steps": None}}}, {"jobs": {"j": {"steps": [None, 5]}}},
    {"jobs": {"j": {"env": "x", "steps": [{"env": "y", "with": "z", "run": 5}]}}},
    {"jobs": {"j": {"container": "img", "services": "x"}}},
    {"on": True, "jobs": {"j": {"steps": []}}},
]


def _docs_categories() -> dict:
    """Map each check slug to the "### Category" it is listed under in _index.md."""
    index = (DOCS / "_index.md").read_text()
    categories = {}
    for block in re.split(r"^### ", index, flags=re.M)[1:]:
        name = block.splitlines()[0].strip()
        for slug in re.findall(r"\(/vulnerabilities/([a-z0-9_]+)/\)", block):
            categories[slug] = name
    return categories


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_rule_has_docs_page_and_test_file(rule):
    assert (DOCS / f"{rule.id}.md").exists(), f"missing docs/content/vulnerabilities/{rule.id}.md"
    assert (Path(__file__).parent / f"test_{rule.id}.py").exists(), f"missing tests/github_actions/checks/test_{rule.id}.py"


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_rule_category_matches_docs_index(rule):
    assert _docs_categories().get(rule.id) == rule.category


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
@pytest.mark.parametrize("workflow", MALFORMED_WORKFLOWS)
async def test_rule_survives_malformed_workflow(rule, workflow):
    assert isinstance(await rule.run({"workflow": workflow}), list)


def test_rule_ids_match_module_names():
    for rule in RULES:
        assert rule.func.__module__ == f"rules.github_actions.checks.{rule.id}"


def test_issue_fills_in_docs_links():
    rule = Rule(id="example_rule", severity="low", category="Best Practices")
    issue = rule.issue("msg", job="build", evidence={"step": "s"}, recommendation="Do the safe thing.")
    assert issue["type"] == "example_rule" and issue["severity"] == "low" and issue["job"] == "build"
    assert issue["evidence"]["step"] == "s"
    assert issue["evidence"]["vulnerability"].endswith("https://actsense.dev/vulnerabilities/example_rule")
    assert issue["recommendation"] == "Do the safe thing. See: https://actsense.dev/vulnerabilities/example_rule"
    assert rule.issue("msg")["recommendation"] == "For mitigation steps, visit: https://actsense.dev/vulnerabilities/example_rule"


def test_rejects_bad_definitions():
    with pytest.raises(ValueError):
        Rule(id="example_rule", severity="severe", category="Best Practices")
    with pytest.raises(TypeError):
        Rule(id="example_rule", severity="low", category="Best Practices").check(lambda wf: [])
    with pytest.raises(ValueError):
        Rule(id=RULES[0].id, severity="low", category="Best Practices").check(lambda workflow: [])


async def test_run_assigns_line_numbers():
    content = "on: push\njobs:\n  call:\n    uses: ./.github/workflows/reusable.yml\n    secrets: inherit\n"
    workflow = {"on": "push", "jobs": {"call": {"uses": "./.github/workflows/reusable.yml", "secrets": "inherit"}}}
    issues = await run_workflow_rules(workflow, content)
    inherit = next(i for i in issues if i["type"] == "secrets_inherit")
    assert inherit["line_number"] == 5
