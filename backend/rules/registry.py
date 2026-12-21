"""Rule registry: each check registers itself, and the auditor runs them all.

A rule lives in ``rules/<platform>/checks/<issue_type>.py`` (for example
``rules/github_actions/checks/secrets_inherit.py``), named after the issue type
it reports, which is also the name of its docs page and its test file. Ids are
unique within a platform; each platform has its own docs section
(``DOCS_SECTIONS``), so the same id can exist on two platforms.

    RULE = Rule(
        id="secrets_inherit",
        severity="medium",
        category="Secrets & Credentials",
        locate=["secrets:"],
    )

    @RULE.check
    def check(workflow):
        return [RULE.issue("...", job=job_name, evidence={...})]

A rule can check these kinds of target, each registered with its own decorator
and given its own inputs, which the function asks for by parameter name:

* ``@RULE.check``            a GitHub Actions workflow file: ``SCOPES["workflow"]``
* ``@RULE.action_check``     a GitHub action's ``action.yml``: ``SCOPES["action"]``
* ``@RULE.repository_check`` every workflow of a repository: ``SCOPES["repository"]``
* ``@RULE.pipeline_check``   a GitLab CI/CD configuration: ``SCOPES["pipeline"]``

Check functions may be async. ``locate`` lists the strings to search for, in
order, near the issue's job to give a workflow issue a line number; a rule that
needs more than that registers a function with ``@RULE.line_finder``.
"""
import asyncio
import importlib
import inspect
import pkgutil
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

from rules.common.lines import find_line_in_block, find_line_number

DOCS_SITE = "https://actsense.dev/"
# Docs section that holds each platform's check pages.
DOCS_SECTIONS = {"github_actions": "vulnerabilities", "gitlab_ci": "gitlab"}
SEVERITIES = ("critical", "high", "medium", "low")
SCOPES = {
    "workflow": ("workflow", "content", "client", "current_repo", "is_public_repo"),
    "action": ("action_ref", "action_yml", "action_content", "dockerfile_content"),
    "repository": ("workflow_actions",),
    "pipeline": ("pipeline", "content"),
}

# (platform, id) -> rule
_RULES: Dict[tuple, "Rule"] = {}
_loaded_platforms: set = set()


@dataclass
class Rule:
    id: str
    severity: str
    category: str
    locate: Sequence[str] = ()
    # Other severities an issue of this rule can carry, chosen per finding.
    severities: Sequence[str] = ()
    # Issue types reported under this rule's docs page besides ``id`` itself
    # (long_term_cloud_credentials reports long_term_{aws,azure,gcp}_credentials).
    types: Sequence[str] = ()
    # Run the check in a worker thread, for checks that wait on a subprocess.
    blocking: bool = False
    # Set from the module path when the first check registers.
    platform: str = "github_actions"
    checks: Dict[str, Callable[..., Any]] = field(default_factory=dict)
    find_line: Optional[Callable[[Dict[str, Any], str], Optional[int]]] = None

    def __post_init__(self) -> None:
        for severity in (self.severity, *self.severities):
            if severity not in SEVERITIES:
                raise ValueError(f"Rule '{self.id}' has unknown severity '{severity}'")

    @property
    def docs_url(self) -> str:
        return f"{DOCS_SITE}{DOCS_SECTIONS[self.platform]}/{self.id}"

    def _register(self, scope: str, func: Callable[..., Any]) -> Callable[..., Any]:
        unknown = set(inspect.signature(func).parameters) - set(SCOPES[scope])
        if unknown:
            raise TypeError(f"Rule '{self.id}' asks for unknown inputs {sorted(unknown)}; choose from {SCOPES[scope]}")
        if scope in self.checks:
            raise ValueError(f"Rule '{self.id}' registers two {scope} checks")
        module = func.__module__.split(".")
        if len(module) > 2 and module[0] == "rules" and module[1] in DOCS_SECTIONS:
            self.platform = module[1]
        if _RULES.get((self.platform, self.id), self) is not self:
            raise ValueError(f"Rule '{self.id}' is registered twice")
        self.checks[scope] = func
        _RULES[(self.platform, self.id)] = self
        return func

    def check(self, func: Callable[..., Any]) -> Callable[..., Any]:
        """Register ``func`` as this rule's workflow check. Returns it unchanged."""
        return self._register("workflow", func)

    def action_check(self, func: Callable[..., Any]) -> Callable[..., Any]:
        """Register ``func`` as this rule's ``action.yml`` check. Returns it unchanged."""
        return self._register("action", func)

    def repository_check(self, func: Callable[..., Any]) -> Callable[..., Any]:
        """Register ``func`` as this rule's whole-repository check. Returns it unchanged."""
        return self._register("repository", func)

    def pipeline_check(self, func: Callable[..., Any]) -> Callable[..., Any]:
        """Register ``func`` as this rule's GitLab CI/CD configuration check. Returns it unchanged."""
        return self._register("pipeline", func)

    def line_finder(self, func: Callable[[Dict[str, Any], str], Optional[int]]) -> Callable[..., Any]:
        """Register ``func(issue, content)`` to find a workflow issue's line instead of ``locate``."""
        self.find_line = func
        return func

    def issue(self, message: str, *, evidence: Optional[Dict[str, Any]] = None, recommendation: Optional[str] = None,
              severity: Optional[str] = None, type: Optional[str] = None, see_docs: bool = True, **fields: Any) -> Dict[str, Any]:
        """Build an issue of this rule, with the docs links filled in.

        ``recommendation`` gets " See: <docs url>" appended unless it already
        links the docs or ``see_docs`` is False; without one the issue just
        points at the docs. Extra keyword arguments become top-level fields.
        """
        severity = severity or self.severity
        if severity not in (self.severity, *self.severities):
            raise ValueError(f"Rule '{self.id}' does not declare severity '{severity}'")
        issue_type = type or self.id
        if issue_type not in (self.id, *self.types):
            raise ValueError(f"Rule '{self.id}' does not declare issue type '{issue_type}'")
        evidence = dict(evidence or {})
        evidence.setdefault("vulnerability", f"For detailed information about this vulnerability, visit: {self.docs_url}")
        if recommendation is None:
            recommendation = f"For mitigation steps, visit: {self.docs_url}"
        elif see_docs and self.docs_url not in recommendation:
            recommendation = f"{recommendation} See: {self.docs_url}"
        return {
            "type": issue_type,
            "severity": severity,
            "message": message,
            **fields,
            "evidence": evidence,
            "recommendation": recommendation,
        }

    def line_number(self, issue: Dict[str, Any], content: str) -> Optional[int]:
        if self.find_line:
            return self.find_line(issue, content)
        job = issue.get("job")
        if self.platform == "gitlab_ci" and job:
            # GitLab jobs are top-level keys; search inside the job's own block.
            for term in self.locate:
                line = find_line_in_block(content, job, term)
                if line and content.split("\n")[line - 1].lower().find(term.lower()) >= 0:
                    return line
            return find_line_in_block(content, job, f"{job}:")
        for term in self.locate:
            line = find_line_number(content, term, job)
            if line:
                return line
        return None

    def _call(self, scope: str, inputs: Dict[str, Any]) -> Any:
        func = self.checks[scope]
        return func(**{name: inputs.get(name) for name in inspect.signature(func).parameters})

    def _with_lines(self, found: List[Dict[str, Any]], inputs: Dict[str, Any]) -> List[Dict[str, Any]]:
        content = inputs.get("content")
        if content:
            for issue in found:
                line = self.line_number(issue, content)
                if line:
                    issue["line_number"] = line
        return found

    async def run(self, scope: str, inputs: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Call this rule's ``scope`` check with the inputs it asks for and give its issues line numbers."""
        if self.blocking:
            found = await asyncio.to_thread(self._call, scope, inputs)
        else:
            found = self._call(scope, inputs)
        if inspect.isawaitable(found):
            found = await found
        return self._with_lines(found, inputs)

    def run_sync(self, scope: str, inputs: Dict[str, Any]) -> List[Dict[str, Any]]:
        """``run`` for synchronous callers; the check must not be async."""
        found = self._call(scope, inputs)
        if inspect.isawaitable(found):
            found.close()
            raise TypeError(f"Rule '{self.id}' has an async {scope} check; use run()")
        return self._with_lines(found, inputs)


def all_rules(platform: str = "github_actions") -> List[Rule]:
    """A platform's rules, sorted by id. Imports ``rules.<platform>.checks`` on first use."""
    package = f"rules.{platform}.checks"
    if platform not in _loaded_platforms:
        checks = importlib.import_module(package)
        for module in pkgutil.iter_modules(checks.__path__):
            importlib.import_module(f"{package}.{module.name}")
        _loaded_platforms.add(platform)
    return [rule for (rule_platform, _), rule in sorted(_RULES.items()) if rule_platform == platform]


def rules_for(scope: str, platform: str = "github_actions") -> List[Rule]:
    """The platform's rules that check ``scope``, sorted by id."""
    return [rule for rule in all_rules(platform) if scope in rule.checks]


async def run_rules(scope: str, platform: str = "github_actions", **inputs: Any) -> List[Dict[str, Any]]:
    """Run every ``scope`` check of a platform and return their issues."""
    issues: List[Dict[str, Any]] = []
    for rule in rules_for(scope, platform):
        issues.extend(await rule.run(scope, inputs))
    return issues


def run_rules_sync(scope: str, platform: str = "github_actions", **inputs: Any) -> List[Dict[str, Any]]:
    """``run_rules`` for synchronous callers; every ``scope`` check must be synchronous."""
    issues: List[Dict[str, Any]] = []
    for rule in rules_for(scope, platform):
        issues.extend(rule.run_sync(scope, inputs))
    return issues
