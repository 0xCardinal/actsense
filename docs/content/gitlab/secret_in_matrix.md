# Secret in Matrix

## Description

A `parallel:matrix` entry carries a credential, either under a secret-looking key, as a literal token, or as a reference to a secret variable. Matrix values become part of each generated job's name and are shown in the pipeline UI and API, so they are not treated as secrets.

## Vulnerable Instance

- A matrix key has a secret-looking name, a value matches a token format, or a value references a credential variable.

```yaml
deploy:
  script: [./deploy.sh]
  parallel:
    matrix:
      - REGION: [eu, us]
        API_TOKEN: [tok-eu-1234567890, tok-us-1234567890]
```

## Mitigation Strategies

1. **Keep matrices non-sensitive**
   Use matrix values for dimensions such as regions, versions and platforms.

2. **Select secrets inside the job**
   Store one masked variable per region and pick it by the matrix value in the script.

### Secure Version

```diff
 deploy:
-  script: [./deploy.sh]
+  script:
+    - ./deploy.sh --region "$REGION"   # reads API_TOKEN_EU / API_TOKEN_US from masked CI/CD variables
   parallel:
     matrix:
       - REGION: [eu, us]
-        API_TOKEN: [tok-eu-1234567890, tok-us-1234567890]
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Job names and matrix values are visible to everyone who can view pipelines. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Credential disclosure. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | Every generated job and its viewers. |

## References

- GitLab Docs, "CI/CD YAML syntax reference", https://docs.gitlab.com/ci/yaml/
- GitLab Docs, "GitLab CI/CD variables", https://docs.gitlab.com/ci/variables/

Catalogue: SEC-15 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
