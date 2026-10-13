"""Rule registry: each check registers itself, and the auditor runs them all.

A rule lives in ``rules/<platform>/checks/<issue_type>.py`` (for example
``rules/github_actions/checks/secrets_inherit.py``), named after the issue type
it reports, which is also the name of its docs page and its test file. Ids are
unique across platforms because the docs URLs are flat. It declares
its metadata with ``Rule(...)`` and marks its check function with ``@RULE.check``:

    RULE = Rule(
        id="secrets_inherit",
        severity="medium",
        category="Secrets & Credentials",
        locate=["secrets:"],
    )

    @RULE.check
    def check(workflow):
        return [RULE.issue("...", job=job_name, evidence={...})]

The check function asks for what it needs by parameter name, from
``CHECK_INPUTS``, and may be async. ``locate`` lists the strings to search for,
in order, near the issue's job to give the issue a line number.
"""
import importlib
import inspect
import pkgutil
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence

from rules.lines import find_line_number

DOCS_URL = "https://actsense.dev/vulnerabilities/"
SEVERITIES = ("critical", "high", "medium", "low")
CHECK_INPUTS = ("workflow", "content", "client", "current_repo", "is_public_repo")

_RULES: Dict[str, "Rule"] = {}
_loaded_platforms: set = set()


@dataclass
class Rule:
    id: str
    severity: str
    category: str
    locate: Sequence[str] = ()
    func: Optional[Callable[..., Any]] = None

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"Rule '{self.id}' has unknown severity '{self.severity}'")

    @property
    def docs_url(self) -> str:
        return DOCS_URL + self.id

    def check(self, func: Callable[..., Any]) -> Callable[..., Any]:
        """Register ``func`` as this rule's check. Returns it unchanged."""
        unknown = set(inspect.signature(func).parameters) - set(CHECK_INPUTS)
        if unknown:
            raise TypeError(f"Rule '{self.id}' asks for unknown inputs {sorted(unknown)}; choose from {CHECK_INPUTS}")
        if self.id in _RULES:
            raise ValueError(f"Rule '{self.id}' is registered twice")
        self.func = func
        _RULES[self.id] = self
        return func

    def issue(self, message: str, *, evidence: Optional[Dict[str, Any]] = None, recommendation: Optional[str] = None, **fields: Any) -> Dict[str, Any]:
        """Build an issue of this rule's type, with the docs links filled in."""
        return {
            "type": self.id,
            "severity": self.severity,
            "message": message,
            **fields,
            "evidence": {
                **(evidence or {}),
                "vulnerability": f"For detailed information about this vulnerability, visit: {self.docs_url}",
            },
            "recommendation": f"{recommendation} See: {self.docs_url}" if recommendation else f"For mitigation steps, visit: {self.docs_url}",
        }

    def line_number(self, issue: Dict[str, Any], content: str) -> Optional[int]:
        for term in self.locate:
            line = find_line_number(content, term, issue.get("job"))
            if line:
                return line
        return None

    async def run(self, inputs: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Call the check with the inputs it asks for and give its issues line numbers."""
        params = inspect.signature(self.func).parameters
        found = self.func(**{name: inputs.get(name) for name in params})
        if inspect.isawaitable(found):
            found = await found
        content = inputs.get("content")
        if content:
            for issue in found:
                line = self.line_number(issue, content)
                if line:
                    issue["line_number"] = line
        return found


def all_rules(platform: str = "github_actions") -> List[Rule]:
    """A platform's rules, sorted by id. Imports ``rules.<platform>.checks`` on first use."""
    package = f"rules.{platform}.checks"
    if platform not in _loaded_platforms:
        checks = importlib.import_module(package)
        for module in pkgutil.iter_modules(checks.__path__):
            importlib.import_module(f"{package}.{module.name}")
        _loaded_platforms.add(platform)
    return [rule for rule_id, rule in sorted(_RULES.items()) if rule.func.__module__.startswith(package + ".")]


async def run_workflow_rules(workflow: Dict[str, Any], content: Optional[str] = None, **inputs: Any) -> List[Dict[str, Any]]:
    """Run every GitHub Actions rule over one workflow and return their issues."""
    available = {"workflow": workflow, "content": content, **inputs}
    issues: List[Dict[str, Any]] = []
    for rule in all_rules():
        issues.extend(await rule.run(available))
    return issues
