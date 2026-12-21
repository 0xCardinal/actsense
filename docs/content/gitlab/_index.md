---
title: "GitLab CI/CD Checks"
heading: "GitLab CI/CD checks"
description: "Every GitLab CI/CD security check actsense runs, with severity, what it means, and how to fix it."
scope: "run against your .gitlab-ci.yml"
note: "**Preview.** These rules run in the actsense backend and are tested, but GitLab projects cannot be audited from the app yet. See the [coverage map](/gitlab/coverage/) for what each check covers and what needs GitLab settings access."
layout: checks
cascade:
  type: docs
  layout: check
---

<!-- The explorer UI is rendered by layouts/checks.html from data/gitlab_checks.json.
     This list is the source of categories and order for
     docs/scripts/build_checks_data.py; rerun it after editing. -->

These are the checks actsense runs against a GitLab CI/CD configuration. Each page explains the misconfiguration, shows a vulnerable and a fixed example, and links to GitLab's documentation.

## Check Categories


### Workflow & Triggers
- [Input Interpolation in Script](/gitlab/input_interpolation_in_script/)
- [Untrusted Variable Evaluated as Code](/gitlab/untrusted_variable_in_eval/)
- [Unvalidated Pipeline Input](/gitlab/unvalidated_pipeline_input/)
- [Critical Job Allows Failure](/gitlab/critical_job_allows_failure/)
- [Forwarded Pipeline Variables](/gitlab/forwarded_pipeline_variables/)
- [Full Git History](/gitlab/full_git_history/)
- [Include Ref from Variable](/gitlab/variable_include_ref/)
- [Error Suppressed in Critical Job](/gitlab/error_suppressed_in_critical_job/)
- [Large Parallel Matrix](/gitlab/large_parallel_matrix/)

### Secrets & Identity
- [Hardcoded Secret](/gitlab/hardcoded_secret/)
- [Hardcoded Cloud Credentials](/gitlab/hardcoded_cloud_credentials/)
- [Long-Lived Cloud Credentials](/gitlab/long_lived_cloud_credentials/)
- [Secret in CI Variables](/gitlab/secret_in_ci_variables/)
- [Secret Printed to Log](/gitlab/secret_printed_to_log/)
- [Debug Trace Enabled](/gitlab/debug_trace_enabled/)
- [Secret in dotenv Report](/gitlab/secret_in_dotenv_report/)
- [Secret in Matrix](/gitlab/secret_in_matrix/)
- [Secret Detection Missing](/gitlab/secret_detection_missing/)

### Tokens & Permissions
- [Personal Access Token in CI](/gitlab/personal_access_token_in_ci/)
- [Registry Password on Command Line](/gitlab/registry_password_on_command_line/)

### Runners & Isolation
- [Docker-in-Docker Service](/gitlab/docker_in_docker_service/)
- [Docker Socket Exposed](/gitlab/docker_socket_exposed/)
- [Image Pull Policy If-Not-Present](/gitlab/image_pull_policy_if_not_present/)
- [Deploy Job Without Runner Tags](/gitlab/deploy_job_without_runner_tags/)

### Supply Chain
- [Unpinned Project Include](/gitlab/unpinned_project_include/)
- [Short SHA Include Ref](/gitlab/short_sha_include_ref/)
- [Remote Include Without Integrity](/gitlab/remote_include_without_integrity/)
- [Insecure Remote Include](/gitlab/insecure_remote_include/)
- [Unpinned Component](/gitlab/unpinned_component/)
- [Unpinned Image](/gitlab/unpinned_image/)
- [Image Without Digest](/gitlab/image_without_digest/)
- [Unpinned npm Packages](/gitlab/unpinned_npm_packages/)
- [Unpinned Python Packages](/gitlab/unpinned_python_packages/)
- [Curl Piped to Shell](/gitlab/curl_pipe_shell/)
- [Unverified Download](/gitlab/unverified_download/)
- [Obfuscated Execution](/gitlab/obfuscated_execution/)
- [Inconsistent Include Versions](/gitlab/inconsistent_include_versions/)
- [Unpinned Repository Clone](/gitlab/unpinned_repository_clone/)
- [pip Extra Index URL](/gitlab/extra_index_url/)

### Artifacts & Cache
- [Broad Artifact Paths](/gitlab/broad_artifact_paths/)
- [Sensitive Files in Artifacts](/gitlab/sensitive_files_in_artifacts/)
- [Long Artifact Expiry](/gitlab/long_artifact_expiry/)
- [Unprotected Cache](/gitlab/unprotected_cache/)
- [Deploy Job Downloads All Artifacts](/gitlab/deploy_job_downloads_all_artifacts/)
- [Untrusted Artifact to Deploy](/gitlab/untrusted_artifact_to_deploy/)

### Deployments
- [Deploy from Any Ref](/gitlab/deploy_from_any_ref/)
- [Deploy Without Resource Group](/gitlab/deploy_without_resource_group/)
- [Dynamic Environment Without Stop](/gitlab/dynamic_environment_without_stop/)
