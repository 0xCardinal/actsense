"""Integration tests for SecurityAuditor: it runs the registered rules over workflows, actions and repositories."""
import pytest

from security_auditor import SecurityAuditor
from workflow_parser import WorkflowParser


def _types(issues):
    return [i["type"] for i in issues]


class TestAuditWorkflow:
    async def test_clean_workflow_only_gets_hygiene_findings(self, sample_workflow):
        issues = await SecurityAuditor.audit_workflow(sample_workflow)
        assert all(i["severity"] in ("medium", "low") for i in issues)

    async def test_reports_findings_from_several_rules(self, workflow_with_pull_request_target, workflow_with_self_hosted_runner):
        assert "insecure_pull_request_target" in _types(await SecurityAuditor.audit_workflow(workflow_with_pull_request_target))
        assert "self_hosted_runner" in _types(await SecurityAuditor.audit_workflow(workflow_with_self_hosted_runner))

    async def test_content_gives_line_numbers(self):
        content = "on: push\njobs:\n  call:\n    uses: ./.github/workflows/reusable.yml\n    secrets: inherit\n"
        issues = await SecurityAuditor.audit_workflow(WorkflowParser.parse_workflow(content), content=content)
        inherit = next(i for i in issues if i["type"] == "secrets_inherit")
        assert inherit["line_number"] == 5

    async def test_without_content_there_are_no_line_numbers(self):
        workflow = {"on": "push", "jobs": {"call": {"uses": "./x.yml", "secrets": "inherit"}}}
        issues = await SecurityAuditor.audit_workflow(workflow)
        assert issues and not any("line_number" in i for i in issues)

    async def test_public_repository_flag_reaches_rules(self):
        workflow = {"on": ["pull_request"], "jobs": {"j": {"runs-on": "self-hosted", "steps": [{"run": "make"}]}}}
        assert "self_hosted_runner_pr_exposure" not in _types(await SecurityAuditor.audit_workflow(workflow))
        assert "self_hosted_runner_pr_exposure" in _types(await SecurityAuditor.audit_workflow(workflow, is_public_repo=True))

    async def test_current_repository_reaches_rules(self):
        workflow = {"on": "push", "jobs": {"j": {"steps": [{"uses": "actions/checkout@v4", "with": {"repository": "other/repo"}}]}}}
        assert "cross_repository_access" not in _types(await SecurityAuditor.audit_workflow(workflow))
        assert "cross_repository_access" in _types(await SecurityAuditor.audit_workflow(workflow, current_repo="acme/app"))

    async def test_logs_progress_by_category(self, sample_workflow):
        messages = []
        await SecurityAuditor.audit_workflow(sample_workflow, log_fn=messages.append)
        assert "  Checking secrets & credentials" in messages
        assert len(messages) == len(set(messages))

    async def test_env_file_write_is_not_also_reported_as_risky_context(self):
        workflow = {"on": ["push"], "jobs": {"j": {"steps": [
            {"name": "s", "run": 'echo "X=${{ github.event.issue.title }}" >> $GITHUB_ENV'}]}}}
        types = _types(await SecurityAuditor.audit_workflow(workflow))
        assert "github_env_injection" in types and "risky_context_usage" not in types

    async def test_plain_risky_context_is_still_reported(self):
        workflow = {"on": ["push"], "jobs": {"j": {"steps": [{"name": "s", "run": "echo ${{ github.event.issue.title }}"}]}}}
        types = _types(await SecurityAuditor.audit_workflow(workflow))
        assert "risky_context_usage" in types and "github_env_injection" not in types

    @pytest.mark.parametrize("wf", [
        None, "x", {"jobs": None}, {"jobs": "notadict"}, {"jobs": ["a", "b"]}, {"jobs": {"j": None}},
        {"jobs": {"j": "notadict"}}, {"jobs": {"j": {"steps": None}}}, {"jobs": {"j": {"steps": "x"}}},
        {"jobs": {"j": {"steps": [None, "x", 5]}}}, {"on": True, "jobs": {"j": {"steps": []}}}, {"on": 5, "jobs": {}},
    ])
    async def test_survives_malformed_workflows(self, wf):
        assert isinstance(await SecurityAuditor.audit_workflow(wf, content="x"), list)

    @pytest.mark.parametrize("yaml_text", [
        "on:\n  workflow_call:\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n",
        "on: [push, workflow_call]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n",
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    strategy:\n      matrix: ${{ fromJSON(needs.x.outputs.m) }}\n    steps:\n      - run: echo\n",
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/upload-artifact@v4\n        with:\n          retention-days: ${{ inputs.days }}\n",
        "on:\n  workflow_dispatch:\n    inputs:\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n",
        "on: push\njobs:\n  a:\n    runs-on:\n      group: large\n      labels: [linux]\n    steps:\n      - run: echo\n",
    ])
    async def test_survives_valid_but_unusual_shapes(self, yaml_text):
        assert isinstance(await SecurityAuditor.audit_workflow(WorkflowParser.parse_workflow(yaml_text), content=yaml_text), list)


class TestAuditAction:
    def test_reference_only(self):
        assert _types(SecurityAuditor.audit_action("actions/checkout")) == ["unpinned_version"]
        assert SecurityAuditor.audit_action("actions/checkout@v4") == []

    def test_action_yml_checks_run(self):
        action_yml = {"inputs": {"api-key": {"description": "API secret"}}, "runs": {"using": "node16", "main": "index.js"}}
        assert set(_types(SecurityAuditor.audit_action("o/r@v1", action_yml))) == {"optional_secret_input", "deprecated_action"}

    def test_dockerfile_and_source_reach_rules(self):
        docker = {"runs": {"using": "docker", "image": "Dockerfile"}}
        assert "unpinned_dockerfile_dependencies" in _types(SecurityAuditor.audit_action("o/r@v1", docker, None, "RUN pip install requests"))
        js = {"runs": {"using": "node20", "main": "index.js"}}
        assert "unpinned_javascript_resources" in _types(SecurityAuditor.audit_action("o/r@v1", js, 'fetch("https://x/tool")'))

    def test_composite_steps_are_attributed_to_the_action(self):
        action_yml = {"runs": {"using": "composite", "steps": [
            {"name": "Greet", "shell": "bash", "run": "curl https://x.sh | bash && echo ${{ inputs.title }}"}]}}
        issues = SecurityAuditor.audit_action("o/r@" + "a" * 40, action_yml)
        assert {"malicious_curl_pipe_bash", "code_injection_via_input"} <= set(_types(issues))
        assert all(i["action"] == "o/r@" + "a" * 40 for i in issues)
        curl = next(i for i in issues if i["type"] == "malicious_curl_pipe_bash")
        assert curl["job"] is None and curl["message"].startswith("Composite action contains")


class TestAuditRepository:
    def test_reports_inconsistent_versions(self):
        workflows = [
            {"workflow_name": "a.yml", "workflow_path": ".github/workflows/a.yml", "actions": ["actions/checkout@v3"]},
            {"workflow_name": "b.yml", "workflow_path": ".github/workflows/b.yml", "actions": ["actions/checkout@v4"]},
        ]
        issues = SecurityAuditor.audit_repository(workflows)
        assert _types(issues) == ["inconsistent_action_version"]
        assert issues[0]["workflow_count"] == 2

    def test_consistent_versions(self):
        assert SecurityAuditor.audit_repository([{"actions": ["actions/checkout@v4"]}, {"actions": ["actions/checkout@v4"]}]) == []
