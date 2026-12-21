"""The same action used at different versions across a repository's workflows.

Reported once per action on the repository, listing every version and the
workflows that use it.
"""
from rules.registry import Rule

RULE = Rule(
    id="inconsistent_action_version",
    severity="low",
    category="Action Pinning & Immutability",
)


@RULE.repository_check
def check(workflow_actions):
    """``workflow_actions``: [{"workflow_name", "workflow_path", "actions": ["owner/repo@v1", ...]}]."""
    # action name (without ref) -> {version: [usage]}
    versions_by_action = {}
    for workflow_info in workflow_actions or []:
        for action_ref in workflow_info.get('actions', []):
            if "@" not in action_ref:
                continue
            action_name, version = action_ref.rsplit("@", 1)
            versions_by_action.setdefault(action_name, {}).setdefault(version, []).append({
                'version': version,
                'workflow_name': workflow_info.get('workflow_name', ''),
                'workflow_path': workflow_info.get('workflow_path', ''),
                'full_action_ref': action_ref,
            })

    issues = []
    for action_name, versions in versions_by_action.items():
        if len(versions) < 2:
            continue
        versions_list = list(versions.keys())
        usages = [usage for version_usages in versions.values() for usage in version_usages]
        issues.append(RULE.issue(
            f"Action '{action_name}' is used with different versions ({', '.join(sorted(versions_list))}) across {len(usages)} workflow file(s). This can lead to inconsistent behavior and security vulnerabilities.",
            action=action_name,
            versions=versions_list,
            version_count=len(versions_list),
            workflows=usages,
            workflow_count=len(usages),
            evidence={
                "action_name": action_name,
                "versions_found": versions_list,
                "version_count": len(versions_list),
                "workflow_count": len(usages),
            },
        ))
    return issues
