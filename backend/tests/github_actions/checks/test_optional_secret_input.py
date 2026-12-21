from rules.github_actions.checks.optional_secret_input import check


def _action(**input_def):
    return {"inputs": {"api-key": {"description": "The secret API key", **input_def}}}


def test_flags_optional_secret_input():
    issues = check(_action(), "o/r@v1")
    assert len(issues) == 1
    assert issues[0]["type"] == "optional_secret_input"
    assert issues[0]["evidence"]["input"] == "api-key"


def test_ignores_required_secret_input():
    assert check(_action(required=True), "o/r@v1") == []


def test_ignores_token_defaulting_to_github_token():
    action = {"inputs": {"token": {"description": "GitHub token", "default": "${{ github.token }}"}}}
    assert check(action, "o/r@v1") == []


def test_ignores_non_secret_inputs_and_missing_action_yml():
    assert check({"inputs": {"name": {"description": "Who to greet"}}}, "o/r@v1") == []
    assert check(None, "o/r@v1") == []
