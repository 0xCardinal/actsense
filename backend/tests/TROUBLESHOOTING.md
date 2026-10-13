# Test troubleshooting

### `ModuleNotFoundError` or `ImportError`

Run the tests from `backend/` through uv, which installs the dependencies in `pyproject.toml` and puts `backend/` on the import path:

```bash
cd backend
uv sync
uv run pytest
```

### A rule test fails after changing a rule

Run that rule's tests on their own with full tracebacks:

```bash
uv run pytest tests/github_actions/checks/test_<issue_type>.py --tb=long
```

### `test_findings_match_golden` fails

A rule now reports something different for one of the samples in `tests/github_actions/golden/`. The assertion message names the sample and lists the missing and unexpected findings. If the change is intended, regenerate `expected.json` with `UPDATE_GOLDEN=1` and review the diff (see [README.md](README.md)).

### `test_registry.py` fails for a new rule

- `test_rule_has_docs_page_and_test_file`: add `docs/content/vulnerabilities/<id>.md` and `tests/github_actions/checks/test_<id>.py`.
- `test_rule_category_matches_docs_index`: list the page in `docs/content/vulnerabilities/_index.md` under the heading the rule's `category` names.
- `test_*_survives_malformed_*`: the rule assumed a well-formed workflow or `action.yml`. Use the helpers in `rules/github_actions/helpers/`, which skip malformed jobs and steps.

### TruffleHog not found

The `trufflehog_secret_detected` rule reports nothing without the `trufflehog` binary. Its tests mock the subprocess and the golden test disables it, so the suite passes either way.

### Async tests fail

`pytest-asyncio` runs in auto mode (`pytest.ini`), so `async def test_...` functions need no decorator. Make sure the dev dependencies are installed with `uv sync`.
