from rules.github_actions.checks.obfuscation_detection import check


def _wf(steps, on="push", **job):
    return {"on": on, "jobs": {"a": {"runs-on": "ubuntu-latest", "steps": steps, **job}}}


def _types(issues):
    return [i["type"] for i in issues]


def test_obfuscation_detection(workflow_with_obfuscation):
    """Test detection of code obfuscation."""
    issues = check(workflow_with_obfuscation)

    obfuscation_issues = [i for i in issues if i.get("type") == "obfuscation_detection"]
    assert len(obfuscation_issues) > 0
    assert "actsense.dev/vulnerabilities/obfuscation_detection" in obfuscation_issues[0]["evidence"]["vulnerability"]


def test_array_expansion_and_colour_codes_are_not_obfuscation():
    wf = _wf([{"run": 'echo "${FILES[*]}"\nprintf "\\033[0;31mred\\033[0m"\necho -e "\\x1b[1m"'}])
    assert check(wf) == []


def test_encoded_string_is_obfuscation():
    wf = _wf([{"run": 'printf "\\x63\\x75\\x72\\x6c\\x20" | sh'}])
    assert "obfuscation_detection" in _types(check(wf))
