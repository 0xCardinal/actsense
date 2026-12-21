# Long Artifact Expiry

## Description

A job keeps its artifacts for more than 90 days, or forever (`expire_in: never`). Build outputs, and anything sensitive inside them, stay downloadable long after anyone needs them, and old vulnerable builds remain available.

## Vulnerable Instance

- `artifacts:expire_in` is `never` or longer than 90 days.

```yaml
build:
  script: [make]
  artifacts:
    paths: [dist/]
    expire_in: never
```

## Mitigation Strategies

1. **Shorten retention**
   Use the shortest period anyone needs, typically days to weeks.

2. **Publish releases properly**
   Put release outputs in the package or container registry, or attach them to a release.

### Secure Version

```diff
 build:
   script: [make]
   artifacts:
     paths: [dist/]
-    expire_in: never
+    expire_in: 2 weeks
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Low](https://img.shields.io/badge/-Low-green?style=flat-square) | Extends the exposure window rather than creating one. |
| Risk | ![Low](https://img.shields.io/badge/-Low-green?style=flat-square) | Old outputs remain available. |
| Blast radius | ![Contained](https://img.shields.io/badge/-Contained-green?style=flat-square) | The job's artifacts. |

## References

- GitLab Docs, "Job artifacts", https://docs.gitlab.com/ci/jobs/job_artifacts/

Catalogue: ART-03 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
