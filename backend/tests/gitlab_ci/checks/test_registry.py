"""Checks that hold for every registered GitLab CI/CD rule."""
import re
from pathlib import Path

import pytest

from rules.gitlab_ci.helpers.pipeline import load_pipeline
from rules.registry import all_rules

ROOT = Path(__file__).resolve().parents[4]
DOCS = ROOT / "docs" / "content" / "gitlab"
RULES = all_rules("gitlab_ci")

MALFORMED_PIPELINES = [
    {}, {"include": 5}, {"include": [None, 5, {"project": 5}]}, {"variables": "x"}, {"variables": {"A": None, "B": [1]}},
    {"job": None}, {"job": "x"}, {"job": {"script": None}}, {"job": {"script": [None, 5, {"a": "b"}]}},
    {"job": {"image": 5, "services": "x", "environment": 5, "artifacts": "x", "cache": [None], "parallel": {"matrix": "x"}}},
    {"job": {"extends": [".missing", 5], "rules": "x", "needs": "x", "trigger": "x"}},
    {".a": {"extends": ".b"}, ".b": {"extends": ".a"}, "job": {"extends": ".a"}},
    {"spec": "x"}, {"spec": {"inputs": "x"}}, {"default": "x", "job": {"script": "make"}},
]


def _docs_categories() -> dict:
    index = (DOCS / "_index.md").read_text()
    categories = {}
    for block in re.split(r"^### ", index, flags=re.M)[1:]:
        name = block.splitlines()[0].strip()
        for slug in re.findall(r"\(/gitlab/([a-z0-9_]+)/\)", block):
            categories.setdefault(slug, set()).add(name)
    return categories


def test_rules_are_registered():
    assert len(RULES) >= 40


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_rule_has_docs_page_and_test_file(rule):
    assert (DOCS / f"{rule.id}.md").exists(), f"missing docs/content/gitlab/{rule.id}.md"
    assert (Path(__file__).parent / f"test_{rule.id}.py").exists(), f"missing tests/gitlab_ci/checks/test_{rule.id}.py"


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_rule_category_matches_docs_index(rule):
    assert rule.category in _docs_categories().get(rule.id, set())


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_issues_link_to_the_gitlab_docs(rule):
    assert rule.docs_url == f"https://actsense.dev/gitlab/{rule.id}"


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
@pytest.mark.parametrize("pipeline", MALFORMED_PIPELINES)
def test_rule_survives_malformed_pipeline(rule, pipeline):
    assert isinstance(rule.run_sync("pipeline", {"pipeline": pipeline, "content": "x"}), list)


def test_rule_ids_match_module_names():
    for rule in RULES:
        for func in rule.checks.values():
            assert func.__module__ == f"rules.gitlab_ci.checks.{rule.id}"


def test_loader_survives_bad_yaml():
    assert load_pipeline("a: [") == {}
    assert load_pipeline("") == {}
    assert load_pipeline("- just\n- a list\n") == {}
