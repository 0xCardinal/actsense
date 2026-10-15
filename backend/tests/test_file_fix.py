from file_fix import file_fix


def _new(result):
    return [r["text"] for r in result["rows"] if r["kind"] != "del"]


def _removed(result):
    return [r["text"] for r in result["rows"] if r["kind"] == "del"]


def test_moves_untrusted_expressions_into_env():
    content = """on: pull_request_target
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - name: Greet
        run: |
          echo "Title: ${{ github.event.pull_request.title }}"
          echo ${{ github.head_ref }} ${{ github.sha }}
"""
    result = file_fix({"type": "shell_injection", "job": "greet", "line_number": 8}, content)
    new = _new(result)
    assert '          echo "Title: ${PULL_REQUEST_TITLE}"' in new
    assert '          echo "${HEAD_REF}" ${{ github.sha }}' in new
    env_at = new.index("        env:")
    assert new[env_at + 1:env_at + 3] == ["          PULL_REQUEST_TITLE: ${{ github.event.pull_request.title }}",
                                          "          HEAD_REF: ${{ github.head_ref }}"]
    assert env_at < new.index("        run: |")
    assert "through env:" in result["summary"]


def test_env_goes_after_a_dash_run_and_into_an_existing_env():
    dash = "on: issues\njobs:\n  j:\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n"
    new = _new(file_fix({"type": "shell_injection", "job": "j", "line_number": 5}, dash))
    assert new[4:7] == ['      - run: echo "${ISSUE_TITLE}"', "        env:", "          ISSUE_TITLE: ${{ github.event.issue.title }}"]
    existing = ("on: issues\njobs:\n  j:\n    steps:\n      - env:\n          A: b\n"
                "        run: echo ${{ github.event.issue.body }}\n")
    new = _new(file_fix({"type": "shell_injection", "job": "j", "line_number": 7}, existing))
    assert new[4:7] == ["      - env:", "          ISSUE_BODY: ${{ github.event.issue.body }}", "          A: b"]


def test_checkout_of_pr_head_goes_back_to_base_and_submodules_off():
    content = """on: pull_request_target
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          submodules: recursive
"""
    result = file_fix({"type": "untrusted_submodule_checkout", "job": "build", "line_number": 5}, content)
    assert _removed(result) == ["          ref: ${{ github.event.pull_request.head.sha }}", "          submodules: recursive"]
    assert "          submodules: false" in _new(result)
    only_ref = "on: pull_request_target\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.head_ref }}\n"
    assert _removed(file_fix({"type": "insecure_pull_request_target", "job": "b", "line_number": 5}, only_ref)) == \
        ["        with:", "          ref: ${{ github.head_ref }}"]


def test_persist_credentials_and_permissions():
    content = "on: push\npermissions: write-all\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n      - run: make\n"
    new = _new(file_fix({"type": "unsafe_checkout", "job": "b", "line_number": 6}, content))
    assert new[5:8] == ["      - uses: actions/checkout@v4", "        with:", "          persist-credentials: false"]
    assert _new(file_fix({"type": "github_token_write_all", "job": "b", "line_number": 2}, content))[1:3] == \
        ["permissions:", "  contents: read"]
    missing = "on: push\njobs:\n  b:\n    steps: []\n"
    assert _new(file_fix({"type": "missing_permissions", "line_number": 1}, missing))[1:3] == ["permissions:", "  contents: read"]


def test_no_fix_when_nothing_applies():
    assert file_fix({"type": "no_hash_pinning", "line_number": 1}, "on: push\n") is None
    assert file_fix({"type": "shell_injection", "job": "j", "line_number": 4},
                    "on: push\njobs:\n  j:\n    steps:\n      - run: echo ${{ github.sha }}\n") is None
    assert file_fix({"type": "shell_injection"}, None) is None
