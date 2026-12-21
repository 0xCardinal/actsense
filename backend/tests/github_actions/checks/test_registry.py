"""Checks that hold for every registered rule, and for the registry itself."""
import re
import threading
from pathlib import Path

import pytest

from rules.registry import Rule, all_rules, rules_for, run_rules, run_rules_sync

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
MALFORMED_ACTIONS = [
    None, "x", {}, {"runs": "x"}, {"inputs": "x"}, {"runs": {"using": "composite", "steps": "x"}},
    {"runs": {"using": "composite", "steps": [None, 5, {"run": 5, "uses": 5}]}},
    {"runs": {"using": "docker", "image": 5}},
]


def _docs_categories() -> dict:
    """Map each check slug to the "### Category" headings it is listed under in _index.md."""
    index = (DOCS / "_index.md").read_text()
    categories = {}
    for block in re.split(r"^### ", index, flags=re.M)[1:]:
        name = block.splitlines()[0].strip()
        for slug in re.findall(r"\(/vulnerabilities/([a-z0-9_]+)/\)", block):
            categories.setdefault(slug, set()).add(name)
    return categories


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_rule_has_docs_page_and_test_file(rule):
    assert (DOCS / f"{rule.id}.md").exists(), f"missing docs/content/vulnerabilities/{rule.id}.md"
    assert (Path(__file__).parent / f"test_{rule.id}.py").exists(), f"missing tests/github_actions/checks/test_{rule.id}.py"


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_rule_category_matches_docs_index(rule):
    assert rule.category in _docs_categories().get(rule.id, set())


@pytest.mark.parametrize("rule", rules_for("workflow"), ids=lambda r: r.id)
@pytest.mark.parametrize("workflow", MALFORMED_WORKFLOWS)
async def test_workflow_rule_survives_malformed_workflow(rule, workflow):
    assert isinstance(await rule.run("workflow", {"workflow": workflow}), list)


@pytest.mark.parametrize("rule", rules_for("action"), ids=lambda r: r.id)
@pytest.mark.parametrize("action_yml", MALFORMED_ACTIONS)
def test_action_rule_survives_malformed_action(rule, action_yml):
    assert isinstance(rule.run_sync("action", {"action_ref": "o/r@v1", "action_yml": action_yml}), list)


def test_rule_ids_match_module_names():
    for rule in RULES:
        for func in rule.checks.values():
            assert func.__module__ == f"rules.github_actions.checks.{rule.id}"


def test_issue_fills_in_docs_links():
    rule = Rule(id="example_rule", severity="low", category="Best Practices")
    issue = rule.issue("msg", job="build", evidence={"step": "s"}, recommendation="Do the safe thing.")
    assert issue["type"] == "example_rule" and issue["severity"] == "low" and issue["job"] == "build"
    assert issue["evidence"]["step"] == "s"
    assert issue["evidence"]["vulnerability"].endswith("https://actsense.dev/vulnerabilities/example_rule")
    assert issue["recommendation"] == "Do the safe thing. See: https://actsense.dev/vulnerabilities/example_rule"
    assert rule.issue("msg")["recommendation"] == "For mitigation steps, visit: https://actsense.dev/vulnerabilities/example_rule"


def test_issue_keeps_explicit_links_and_explanations():
    rule = Rule(id="example_rule", severity="low", category="Best Practices")
    linked = "Read https://actsense.dev/vulnerabilities/example_rule first."
    assert rule.issue("m", recommendation=linked)["recommendation"] == linked
    assert rule.issue("m", recommendation="Upgrade.", see_docs=False)["recommendation"] == "Upgrade."
    assert rule.issue("m", evidence={"vulnerability": "custom"})["evidence"]["vulnerability"] == "custom"


def test_issue_accepts_only_declared_severities_and_types():
    rule = Rule(id="example_rule", severity="high", severities=("critical",), types=("example_rule_variant",), category="x")
    assert rule.issue("m", severity="critical")["severity"] == "critical"
    assert rule.issue("m", type="example_rule_variant")["type"] == "example_rule_variant"
    with pytest.raises(ValueError):
        rule.issue("m", severity="low")
    with pytest.raises(ValueError):
        rule.issue("m", type="other_rule")


def test_rejects_bad_definitions():
    with pytest.raises(ValueError):
        Rule(id="example_rule", severity="severe", category="Best Practices")
    with pytest.raises(TypeError):
        Rule(id="example_rule", severity="low", category="Best Practices").check(lambda wf: [])
    with pytest.raises(TypeError):
        Rule(id="example_rule", severity="low", category="Best Practices").action_check(lambda workflow: [])
    with pytest.raises(ValueError):
        Rule(id=RULES[0].id, severity="low", category="Best Practices").check(lambda workflow: [])


def test_a_rule_cannot_register_two_checks_for_one_scope():
    rule = Rule(id="example_rule", severity="low", category="Best Practices")
    rule.checks["workflow"] = lambda workflow: []  # as if registered, without touching the global registry
    with pytest.raises(ValueError):
        rule.check(lambda workflow: [])


async def test_run_assigns_line_numbers():
    content = "on: push\njobs:\n  call:\n    uses: ./.github/workflows/reusable.yml\n    secrets: inherit\n"
    workflow = {"on": "push", "jobs": {"call": {"uses": "./.github/workflows/reusable.yml", "secrets": "inherit"}}}
    issues = await run_rules("workflow", workflow=workflow, content=content)
    inherit = next(i for i in issues if i["type"] == "secrets_inherit")
    assert inherit["line_number"] == 5


async def test_blocking_checks_run_off_the_event_loop_thread():
    rule = Rule(id="example_rule", severity="low", category="x", blocking=True)
    seen = []
    rule.checks["workflow"] = lambda: seen.append(threading.current_thread()) or []
    await rule.run("workflow", {})
    assert seen and seen[0] is not threading.main_thread()


def test_run_sync_refuses_async_checks():
    rule = Rule(id="example_rule", severity="low", category="x")

    async def check():
        return []

    rule.checks["workflow"] = check
    with pytest.raises(TypeError):
        rule.run_sync("workflow", {})


def test_action_and_repository_scopes_run():
    assert [i["type"] for i in run_rules_sync("action", action_ref="actions/checkout")] == ["unpinned_version"]
    workflows = [{"actions": ["a/b@v1"]}, {"actions": ["a/b@v2"]}]
    assert [i["type"] for i in run_rules_sync("repository", workflow_actions=workflows)] == ["inconsistent_action_version"]
