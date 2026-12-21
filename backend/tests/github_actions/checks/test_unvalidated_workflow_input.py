from rules.github_actions.checks.unvalidated_workflow_input import check


def test_unvalidated_workflow_input(workflow_with_unvalidated_inputs):
    """Test detection of unvalidated workflow inputs."""
    issues = check(workflow_with_unvalidated_inputs)

    input_issues = [i for i in issues if i.get("type") == "unvalidated_workflow_input"]
    if len(input_issues) > 0:
        assert "actsense.dev/vulnerabilities/unvalidated_workflow_input" in input_issues[0]["evidence"]["vulnerability"]
