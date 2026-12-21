from rules.github_actions.checks.unsafe_checkout_ref import check


def test_unsafe_checkout_ref():
    """Test detection of unsafe checkout ref."""
    workflow = {
        "name": "Unsafe Ref",
        "on": {
            "workflow_dispatch": {
                "inputs": {
                    "branch": {"type": "string"}
                }
            }
        },
        "jobs": {
            "test": {
                "runs-on": "ubuntu-latest",
                "steps": [
                    {
                        "name": "Checkout",
                        "uses": "actions/checkout@v4",
                        "with": {
                            "ref": "${{ inputs.branch }}"
                        }
                    }
                ]
            }
        }
    }

    issues = check(workflow)
    ref_issues = [i for i in issues if i.get("type") == "unsafe_checkout_ref"]
    assert len(ref_issues) > 0
    assert "actsense.dev/vulnerabilities/unsafe_checkout_ref" in ref_issues[0]["evidence"]["vulnerability"]
