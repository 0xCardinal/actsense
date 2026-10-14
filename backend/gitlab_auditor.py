"""Run the registered GitLab CI/CD rules over a ``.gitlab-ci.yml``.

The checks live in ``rules/gitlab_ci/checks``, one file per issue type; see
``rules/registry.py`` for how they are declared. Included files are not
fetched: only the configuration passed in is analysed.
"""
from itertools import groupby
from typing import Any, Callable, Dict, List, Optional, Union

from rules.gitlab_ci.helpers.pipeline import load_pipeline
from rules.registry import rules_for


class GitLabAuditor:
    @staticmethod
    async def audit_pipeline(config: Union[str, Dict[str, Any]], log_fn: Optional[Callable[[str], None]] = None) -> List[Dict[str, Any]]:
        """Audit a pipeline configuration, given as YAML text (which also gives issues line numbers) or as parsed data."""
        _log = log_fn or (lambda _: None)
        content = config if isinstance(config, str) else None
        pipeline = load_pipeline(config) if isinstance(config, str) else config if isinstance(config, dict) else {}
        inputs = {"pipeline": pipeline, "content": content}
        issues: List[Dict[str, Any]] = []
        by_category = sorted(rules_for("pipeline", platform="gitlab_ci"), key=lambda rule: rule.category)
        for category, rules in groupby(by_category, key=lambda rule: rule.category):
            _log(f"  Checking {category.lower()}")
            for rule in rules:
                issues.extend(await rule.run("pipeline", inputs))
        return issues
