# Critical Job Allows Failure

## Description

A deploy, release or security-scanning job sets `allow_failure`, so the pipeline passes even when that job fails. A scanner that crashes or finds problems, or a deployment verification that fails, no longer stops the merge or the release. The control appears to be in place while it has no effect.

## Vulnerable Instance

- A job deploys to an environment, runs in a `deploy` or `release` stage, or is named after a scanner (`sast`, `secret_detection`, `dependency_scanning`, `container_scanning`, `dast`) or a release step.
- The job sets `allow_failure: true` or `allow_failure: {exit_codes: ...}`.

```yaml
secret_detection:
  stage: test
  allow_failure: true
  script:
    - gitleaks detect
```

## Mitigation Strategies

1. **Let the job fail the pipeline**
   Remove `allow_failure`; it defaults to `false`.

2. **Handle expected results explicitly**
   If a tool uses a specific exit code for warnings, handle that code in the script instead of ignoring every failure.

3. **Enforce mandatory scans centrally**
   Run required scanners from a pipeline execution policy so project configuration cannot weaken them.

### Secure Version

```diff
 secret_detection:
   stage: test
-  allow_failure: true
   script:
     - gitleaks detect
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Often added to unblock a pipeline and never removed. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Vulnerable or malicious code merges or ships despite a failing control. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | Every change that passes through the pipeline. |

## References

- GitLab Docs, "CI/CD YAML syntax reference", https://docs.gitlab.com/ci/yaml/
- GitLab Docs, "Pipeline execution policies", https://docs.gitlab.com/user/application_security/policies/pipeline_execution_policies/
- GitLab Docs, "Scan execution policies", https://docs.gitlab.com/user/application_security/policies/scan_execution_policies/

Catalogue: WF-11 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
