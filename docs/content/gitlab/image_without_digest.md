# Image Without Digest

## Description

A deploy or release job runs an image pinned by tag but not by digest. Registries let tags be pushed again with different content, so a job holding deployment or publishing credentials may run an image other than the one that was reviewed. Build and test jobs are not reported; [Unpinned Image](/gitlab/unpinned_image/) covers `latest` everywhere.

## Vulnerable Instance

- The job deploys to an environment, or its name contains `deploy`, `release` or `publish`.
- Its image or a service has a version tag and no `@sha256:` digest.

```yaml
deploy:
  environment: production
  image: alpine/k8s:1.30.2
  script: [kubectl apply -f k8s/]
```

## Mitigation Strategies

1. **Reference the digest**
   Use `image: name:tag@sha256:...` so the exact image is pulled.

2. **Update through review**
   Bump digests in merge requests, for example with Renovate.

### Secure Version

```diff
 deploy:
   environment: production
-  image: alpine/k8s:1.30.2
+  image: alpine/k8s:1.30.2@sha256:0f0e0d0c0b0a09080706050403020100f0e0d0c0b0a09080706050403020100
   script: [kubectl apply -f k8s/]
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Low](https://img.shields.io/badge/-Low-green?style=flat-square) | Requires the tag to be overwritten. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | A substituted image holds deployment credentials. |
| Blast radius | ![Wide](https://img.shields.io/badge/-Wide-yellow?style=flat-square) | The deployment target. |

## References

- GitLab Docs, "Pipeline security", https://docs.gitlab.com/ci/pipeline_security/
- GitLab Docs, "CI/CD YAML syntax reference", https://docs.gitlab.com/ci/yaml/

Catalogue: SC-10 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
