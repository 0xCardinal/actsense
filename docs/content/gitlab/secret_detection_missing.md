# Secret Detection Missing

## Description

The pipeline runs no secret detection: it neither includes GitLab's Secret-Detection template or component nor defines a scanner job such as gitleaks or trufflehog. A credential pushed to the repository is not noticed until someone abuses it. A scan execution or pipeline execution policy can enforce the scan from outside this file, which actsense cannot see; in that case this finding can be dismissed.

## Vulnerable Instance

- The configuration defines jobs.
- No include references secret detection, and no job is a secret scanner.

```yaml
build:
  script:
    - make
```

## Mitigation Strategies

1. **Include secret detection**
   Add `include: template: Jobs/Secret-Detection.gitlab-ci.yml` or the secret detection component.

2. **Enforce it centrally**
   Use a scan execution policy so projects cannot remove it.

3. **Scan history once**
   Run a full-history scan after enabling it and rotate anything it finds.

4. **Block at push time**
   Turn on secret push protection where available.

### Secure Version

```diff
+include:
+  - template: Jobs/Secret-Detection.gitlab-ci.yml
+
 build:
   script:
     - make
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Credentials are committed by accident regularly. |
| Risk | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | A detective-control gap rather than a direct exposure. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | Any secret committed to the repository. |

## References

- GitLab Docs, "Secret detection", https://docs.gitlab.com/user/application_security/secret_detection/
- GitLab Docs, "Scan execution policies", https://docs.gitlab.com/user/application_security/policies/scan_execution_policies/

Catalogue: SEC-19 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
