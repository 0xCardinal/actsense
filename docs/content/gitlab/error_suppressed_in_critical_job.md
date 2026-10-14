# Error Suppressed in Critical Job

## Description

A deploy, release or security job discards command failures with `|| true`, `|| exit 0`, `|| :` or `set +e`. The job reports success even when the deployment, verification or scan failed, so the pipeline hides the failure of the control it is meant to enforce.

## Vulnerable Instance

- The job deploys to an environment, runs in a `deploy` or `release` stage, or is a scanning or release job.
- A script line ends in `|| true`, `|| exit 0` or `|| :`, or runs `set +e`.

```yaml
deploy:
  environment: production
  script:
    - ./verify-signature.sh dist/app.tar.gz || true
    - ./deploy.sh
```

## Mitigation Strategies

1. **Let commands fail**
   Remove the suppression so a failing step fails the job.

2. **Handle expected codes explicitly**
   Check for the specific exit code you expect and fail on anything else.

3. **Keep strict shell options**
   Avoid `set +e` in critical jobs.

### Secure Version

```diff
 deploy:
   environment: production
   script:
-    - ./verify-signature.sh dist/app.tar.gz || true
+    - ./verify-signature.sh dist/app.tar.gz
     - ./deploy.sh
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Common shortcut when a step is flaky. |
| Risk | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Failed checks go unnoticed; unverified artifacts can be deployed. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | Whatever the job deploys or releases. |

## References

- GitLab Docs, "CI/CD YAML syntax reference", https://docs.gitlab.com/ci/yaml/
- GitLab Docs, "Pipeline security", https://docs.gitlab.com/ci/pipeline_security/

Catalogue: WF-19 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
