---
title: "GitLab CI/CD coverage map"
description: "How the GitLab CI/CD misconfiguration catalogue maps to actsense rules."
---

This page maps a 126-item catalogue of GitLab CI/CD security misconfigurations to the rules actsense runs. actsense reads the pipeline configuration (`.gitlab-ci.yml`), so it checks 57 of the 126 items there. The rest depend on state that does not live in that file:

- **Needs GitLab settings or API access** (44): protected branches, variables, environments and runners, job token allowlists, approvals and policies are project, group or instance settings.
- **Needs runner, host or cluster configuration** (12): executors, privileges, cleanup and network rules are set in the runner's own configuration or the cluster.
- **Needs review of included or third-party code** (13): judging whether included code or an image publisher is trustworthy needs that code, or a person.

Included files and components are not fetched yet, so rules only see what is written in the file being audited.

## Workflow & triggers

| ID | Misconfiguration | actsense |
| --- | --- | --- |
| WF-01 | Fork merge request pipeline run in the parent project | Needs GitLab settings or API access |
| WF-02 | Protected variables or runners available to merge request pipelines | Needs GitLab settings or API access |
| WF-03 | Merge request pipelines absent, or security jobs left out of them | Needs review of included or third-party code |
| WF-04 | Over-broad or spoofable workflow and job rules | [Deploy from Any Ref](/gitlab/deploy_from_any_ref/) |
| WF-05 | Attacker-controlled value interpolated into a script | [Input Interpolation in Script](/gitlab/input_interpolation_in_script/), [Untrusted Variable Evaluated as Code](/gitlab/untrusted_variable_in_eval/) |
| WF-06 | Pipeline or component inputs not validated | [Unvalidated Pipeline Input](/gitlab/unvalidated_pipeline_input/) |
| WF-07 | Low-privilege users can set pipeline variables | Needs GitLab settings or API access |
| WF-08 | Pipeline trigger token exposed | [Hardcoded Secret](/gitlab/hardcoded_secret/) |
| WF-09 | Scheduled pipeline owned by an over-privileged or stale account | Needs GitLab settings or API access |
| WF-10 | Schedule targets a mutable or unprotected ref | Needs GitLab settings or API access |
| WF-11 | Critical job allowed to fail | [Critical Job Allows Failure](/gitlab/critical_job_allows_failure/) |
| WF-12 | Mandatory checks skippable with skip directives | Needs GitLab settings or API access |
| WF-13 | Downstream variable forwarding too broad | [Forwarded Pipeline Variables](/gitlab/forwarded_pipeline_variables/) |
| WF-14 | Unconstrained cross-project pipeline or clone relationship | [Unpinned Repository Clone](/gitlab/unpinned_repository_clone/) |
| WF-15 | Protected branch allows weak pushes or merges | Needs GitLab settings or API access |
| WF-16 | Approval rules allow self-approval or weakening | Needs GitLab settings or API access |
| WF-17 | Unnecessary full Git history | [Full Git History](/gitlab/full_git_history/) |
| WF-18 | Ref or branch selected from user-controlled input | [Include Ref from Variable](/gitlab/variable_include_ref/) |
| WF-19 | Unsafe failure handling in security or deployment jobs | [Error Suppressed in Critical Job](/gitlab/error_suppressed_in_critical_job/) |
| WF-20 | Excessive matrix or parallel fan-out | [Large Parallel Matrix](/gitlab/large_parallel_matrix/) |
| WF-21 | Pipeline visibility broader than data sensitivity | Needs GitLab settings or API access |

## Secrets & identity

| ID | Misconfiguration | actsense |
| --- | --- | --- |
| SEC-01 | Hard-coded secret in the repository or CI YAML | [Hardcoded Secret](/gitlab/hardcoded_secret/) |
| SEC-02 | Hard-coded cloud credentials | [Hardcoded Cloud Credentials](/gitlab/hardcoded_cloud_credentials/) |
| SEC-03 | Long-lived cloud credentials instead of OIDC | [Long-Lived Cloud Credentials](/gitlab/long_lived_cloud_credentials/) |
| SEC-04 | Sensitive value defined in .gitlab-ci.yml | [Secret in CI Variables](/gitlab/secret_in_ci_variables/) |
| SEC-05 | Sensitive variable not masked or hidden | Needs GitLab settings or API access |
| SEC-06 | Sensitive variable not protected | Needs GitLab settings or API access |
| SEC-07 | Variable environment scope too broad | Needs GitLab settings or API access |
| SEC-08 | Secret expanded into command output | [Secret Printed to Log](/gitlab/secret_printed_to_log/) |
| SEC-09 | Secret exposed to jobs that do not need it | Needs GitLab settings or API access |
| SEC-10 | Debug tracing enabled where secrets exist | [Debug Trace Enabled](/gitlab/debug_trace_enabled/) |
| SEC-11 | Secret passed to an untrusted include or component | Needs review of included or third-party code |
| SEC-12 | Group or instance variable inheritance too broad | Needs GitLab settings or API access |
| SEC-13 | Variable expansion enabled for sensitive data | Needs GitLab settings or API access |
| SEC-14 | Secret stored in a dotenv report or artifact | [Secret in dotenv Report](/gitlab/secret_in_dotenv_report/) |
| SEC-15 | Secrets in parallel:matrix values | [Secret in Matrix](/gitlab/secret_in_matrix/) |
| SEC-16 | Long-lived personal or group token used as CI identity | [Personal Access Token in CI](/gitlab/personal_access_token_in_ci/) |
| SEC-17 | Trigger or deploy token stored in plain text | [Hardcoded Secret](/gitlab/hardcoded_secret/) |
| SEC-18 | OIDC audience or trust conditions too broad | Needs GitLab settings or API access |
| SEC-19 | Secret detection absent | [Secret Detection Missing](/gitlab/secret_detection_missing/) |

## Tokens & permissions

| ID | Misconfiguration | actsense |
| --- | --- | --- |
| TOK-01 | Inbound job token allowlist broad or unenforced | Needs GitLab settings or API access |
| TOK-02 | Fine-grained job token permissions too broad | Needs GitLab settings or API access |
| TOK-03 | CI_JOB_TOKEN exposed in logs or arguments | [Secret Printed to Log](/gitlab/secret_printed_to_log/) |
| TOK-04 | Cross-project job token access too broad | Needs GitLab settings or API access |
| TOK-05 | Privileged user's action gives the pipeline a powerful job token | Needs GitLab settings or API access |
| TOK-06 | Personal access token used where the job token suffices | [Personal Access Token in CI](/gitlab/personal_access_token_in_ci/) |
| TOK-07 | Deploy token has write scope | Needs GitLab settings or API access |
| TOK-08 | Project or group access token over-privileged | Needs GitLab settings or API access |
| TOK-09 | Registry password passed insecurely | [Registry Password on Command Line](/gitlab/registry_password_on_command_line/) |
| TOK-10 | Pull-only job receives registry write credentials | Needs review of included or third-party code |
| TOK-11 | Sensitive runner not protected or tag-bound | Needs GitLab settings or API access |
| TOK-12 | Project roles broad enough to run privileged deployments | Needs GitLab settings or API access |
| TOK-13 | CI configuration files lack protected review ownership | Needs GitLab settings or API access |
| TOK-14 | Security policy project writable by untrusted users | Needs GitLab settings or API access |

## Runners & isolation

| ID | Misconfiguration | actsense |
| --- | --- | --- |
| RUN-01 | Shell executor runs untrusted code | Needs runner, host or cluster configuration |
| RUN-02 | Privileged mode for untrusted jobs | [Docker-in-Docker Service](/gitlab/docker_in_docker_service/) |
| RUN-03 | Host PID namespace or dangerous capabilities | Needs runner, host or cluster configuration |
| RUN-04 | Docker socket mounted into jobs | [Docker Socket Exposed](/gitlab/docker_socket_exposed/) |
| RUN-05 | Job runs as root or has sudo | Needs runner, host or cluster configuration |
| RUN-06 | Persistent runner shared across trust boundaries | Needs runner, host or cluster configuration |
| RUN-07 | Reused workspace keeps attacker-controlled state | Needs runner, host or cluster configuration |
| RUN-08 | Job cleanup disabled on static runners | Needs runner, host or cluster configuration |
| RUN-09 | Runner host stores cloud or deployment credentials | Needs runner, host or cluster configuration |
| RUN-10 | Unrestricted runner network or metadata egress | Needs runner, host or cluster configuration |
| RUN-11 | Fork or merge request jobs reach self-managed runners | Needs GitLab settings or API access |
| RUN-12 | Untrusted jobs on self-managed runners receive secrets | Needs GitLab settings or API access |
| RUN-13 | Instance or group runner serves high-trust jobs | Needs GitLab settings or API access |
| RUN-14 | Sensitive runner accepts untagged jobs | [Deploy Job Without Runner Tags](/gitlab/deploy_job_without_runner_tags/) |
| RUN-15 | Ambiguous runner tags | [Deploy Job Without Runner Tags](/gitlab/deploy_job_without_runner_tags/) |
| RUN-16 | if-not-present pull policy on shared runners | [Image Pull Policy If-Not-Present](/gitlab/image_pull_policy_if_not_present/) |
| RUN-17 | Privileged Docker-in-Docker | [Docker-in-Docker Service](/gitlab/docker_in_docker_service/) |
| RUN-18 | Runner authentication token exposed | [Hardcoded Secret](/gitlab/hardcoded_secret/) |
| RUN-19 | Kubernetes executor over-privileged | Needs runner, host or cluster configuration |

## Supply chain

| ID | Misconfiguration | actsense |
| --- | --- | --- |
| SC-01 | include:project uses a mutable branch or tag | [Unpinned Project Include](/gitlab/unpinned_project_include/) |
| SC-02 | include:remote without integrity | [Remote Include Without Integrity](/gitlab/remote_include_without_integrity/) |
| SC-03 | Remote include from an insecure source | [Insecure Remote Include](/gitlab/insecure_remote_include/) |
| SC-04 | Component at latest or a mutable version | [Unpinned Component](/gitlab/unpinned_component/) |
| SC-05 | Third-party component or include not reviewed | Needs review of included or third-party code |
| SC-06 | Nested includes or components unpinned | Needs review of included or third-party code |
| SC-07 | Short or ambiguous Git ref used as a pin | [Short SHA Include Ref](/gitlab/short_sha_include_ref/) |
| SC-08 | Custom CI configuration path controlled by a lower-trust source | Needs GitLab settings or API access |
| SC-09 | Image uses a mutable tag such as latest | [Unpinned Image](/gitlab/unpinned_image/) |
| SC-10 | High-trust job image not pinned by digest | [Image Without Digest](/gitlab/image_without_digest/) |
| SC-11 | Image publisher or registry untrusted | Needs review of included or third-party code |
| SC-12 | npm dependencies not locked | [Unpinned npm Packages](/gitlab/unpinned_npm_packages/) |
| SC-13 | Python dependencies not locked | [Unpinned Python Packages](/gitlab/unpinned_python_packages/) |
| SC-14 | Dockerfile system dependencies unpinned | Needs review of included or third-party code |
| SC-15 | curl or wget piped into a shell | [Curl Piped to Shell](/gitlab/curl_pipe_shell/) |
| SC-16 | Download without checksum or signature | [Unverified Download](/gitlab/unverified_download/) |
| SC-17 | Obfuscated or base64-decoded payload executed | [Obfuscated Execution](/gitlab/obfuscated_execution/) |
| SC-18 | Typosquatted dependency, image, include or component | Needs review of included or third-party code |
| SC-19 | Referenced project or component missing or takeover-prone | Needs GitLab settings or API access |
| SC-20 | Deprecated or outdated template, component or image | Needs review of included or third-party code |
| SC-21 | Version or ref mismatch, or inconsistent versions | [Inconsistent Include Versions](/gitlab/inconsistent_include_versions/) |
| SC-22 | Cross-repository code fetched without a pin | [Unpinned Repository Clone](/gitlab/unpinned_repository_clone/) |
| SC-23 | Unrestricted outbound network access | Needs runner, host or cluster configuration |
| SC-24 | No integrity verification of produced assets | Needs review of included or third-party code |
| SC-25 | Package forwarding creates dependency confusion | [pip Extra Index URL](/gitlab/extra_index_url/) |

## Artifacts & cache

| ID | Misconfiguration | actsense |
| --- | --- | --- |
| ART-01 | Artifact paths over-broad | [Broad Artifact Paths](/gitlab/broad_artifact_paths/) |
| ART-02 | Artifact access broader than necessary | Needs review of included or third-party code |
| ART-03 | Artifact retention too long | [Long Artifact Expiry](/gitlab/long_artifact_expiry/) |
| ART-04 | Secrets in artifacts or logs | [Sensitive Files in Artifacts](/gitlab/sensitive_files_in_artifacts/) |
| ART-05 | Untrusted artifact consumed by a privileged job | [Untrusted Artifact to Deploy](/gitlab/untrusted_artifact_to_deploy/) |
| ART-06 | Jobs download all earlier artifacts | [Deploy Job Downloads All Artifacts](/gitlab/deploy_job_downloads_all_artifacts/) |
| ART-07 | Protected and unprotected refs share a cache | [Unprotected Cache](/gitlab/unprotected_cache/) |
| ART-08 | Fallback cache crosses a trust boundary | Needs review of included or third-party code |
| ART-09 | Untrusted job pushes a cache used by trusted jobs | Needs review of included or third-party code |
| ART-10 | Persistent workspace or cache reused without cleanup | Needs runner, host or cluster configuration |
| ART-11 | Approval relies on a tamperable scan artifact | Needs GitLab settings or API access |

## Deployments

| ID | Misconfiguration | actsense |
| --- | --- | --- |
| DEP-01 | Production environment not protected | Needs GitLab settings or API access |
| DEP-02 | Production deployment without required approval | Needs GitLab settings or API access |
| DEP-03 | Deployment approvers can self-approve | Needs GitLab settings or API access |
| DEP-04 | Deploy job runs from unprotected refs or merge requests | [Deploy from Any Ref](/gitlab/deploy_from_any_ref/) |
| DEP-05 | No resource_group for deployments | [Deploy Without Resource Group](/gitlab/deploy_without_resource_group/) |
| DEP-06 | Outdated deployment jobs remain runnable | Needs GitLab settings or API access |
| DEP-07 | No deploy freeze for high-risk windows | Needs GitLab settings or API access |
| DEP-08 | Production authority in a broad development project | Needs GitLab settings or API access |
| DEP-09 | Dynamic environment cleanup uncontrolled | [Dynamic Environment Without Stop](/gitlab/dynamic_environment_without_stop/) |

## Registry, Kubernetes & governance

| ID | Misconfiguration | actsense |
| --- | --- | --- |
| PLAT-01 | Release container tags not protected or immutable | Needs GitLab settings or API access |
| PLAT-02 | Registry cross-project access too broad | Needs GitLab settings or API access |
| PLAT-03 | Kubernetes agent CI access too broad | Needs GitLab settings or API access |
| PLAT-04 | Kubernetes agent with broad RBAC and no impersonation | Needs runner, host or cluster configuration |
| PLAT-05 | Kubernetes access not tied to protected refs | Needs GitLab settings or API access |
| PLAT-06 | Kubeconfig leaked into artifacts or logs | [Secret Printed to Log](/gitlab/secret_printed_to_log/), [Sensitive Files in Artifacts](/gitlab/sensitive_files_in_artifacts/) |
| PLAT-07 | Mandatory scans modifiable by project CI | Needs GitLab settings or API access |
| PLAT-08 | CI/CD audit coverage insufficient | Needs GitLab settings or API access |
