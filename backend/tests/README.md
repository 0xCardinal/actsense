# Backend tests

## Layout

- `conftest.py` - Shared fixtures: sample workflows with and without specific problems.
- `github_actions/checks/test_<issue_type>.py` - Tests for one rule each, named after the rule in `rules/github_actions/checks/`.
- `github_actions/checks/test_registry.py` - Invariants every rule must meet: it has a docs page and a test file, its category matches `docs/content/vulnerabilities/_index.md`, and it does not crash on malformed workflows or `action.yml` files.
- `github_actions/test_golden.py` - Audits the samples in `github_actions/golden/` and compares every finding (messages, evidence and line numbers included) with `golden/expected.json`. API-backed checks run against a fake GitHub client.
- `gitlab_ci/checks/test_<issue_type>.py`, `gitlab_ci/checks/test_registry.py`, `gitlab_ci/test_golden.py` - The same for the GitLab CI/CD rules in `rules/gitlab_ci/checks/`; their docs pages live in `docs/content/gitlab/`. `gitlab_ci/test_pipeline_helpers.py` covers how a `.gitlab-ci.yml` is read (`extends`, `default:`, `!reference`, `spec:`).
- `test_security_auditor.py` - Integration tests for `SecurityAuditor`, which runs the GitHub Actions rules.
- `test_*.py` - Tests for the other backend modules.

## Running

```bash
cd backend
uv run pytest
```

Run one rule's tests, or everything matching a keyword:

```bash
uv run pytest tests/github_actions/checks/test_secrets_inherit.py
uv run pytest -k secrets
```

With coverage:

```bash
uv run pytest --cov=. --cov-report=html
```

## Adding a rule

Add `github_actions/checks/test_<issue_type>.py` next to the rule. Call the rule's check function directly and cover the case it reports and the cases it must not report:

```python
from rules.github_actions.checks.secrets_inherit import check


def test_flags_secrets_inherit():
    wf = {"jobs": {"call": {"uses": "./.github/workflows/reusable.yml", "secrets": "inherit"}}}
    assert [i["type"] for i in check(wf)] == ["secrets_inherit"]


def test_ignores_explicit_secrets():
    wf = {"jobs": {"call": {"uses": "./.github/workflows/reusable.yml", "secrets": {"t": "${{ secrets.T }}"}}}}
    assert check(wf) == []
```

`test_registry.py` already checks the docs links and malformed input for every rule. To make the golden test cover the rule too, add a sample to `github_actions/golden/` that triggers it and regenerate the expected output (see below); `test_every_rule_fires_somewhere_in_the_corpus` fails until some sample does.

## When the golden test fails

The failure lists the findings that disappeared and the ones that appeared for each sample. If the change is intended, regenerate the expected output and review the diff before committing:

```bash
UPDATE_GOLDEN=1 uv run pytest tests/github_actions/test_golden.py   # or tests/gitlab_ci/test_golden.py
git diff tests/*/golden/expected.json
```

See [TROUBLESHOOTING.md](TROUBLESHOOTING.md) for common setup problems.
