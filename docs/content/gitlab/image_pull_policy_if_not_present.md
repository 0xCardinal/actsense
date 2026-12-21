# Image Pull Policy If-Not-Present

## Description

A job or service image sets `pull_policy: if-not-present` (or `never`). The runner then reuses an image with that name already on the host instead of pulling it from the registry. On a shared runner, an earlier job can build or tag a malicious image under the same name, and this job runs it.

## Vulnerable Instance

- An `image:` or `services:` entry sets `pull_policy` to `if-not-present` or `never`.

```yaml
test:
  image:
    name: registry.example.com/ci/node:20
    pull_policy: if-not-present
  script: [npm test]
```

## Mitigation Strategies

1. **Always pull on shared runners**
   Use `pull_policy: always` (the default for most runners).

2. **Pin by digest**
   With a digest, a cached image is only used when it is exactly the expected one.

3. **Keep cached pulls to dedicated runners**
   Only use `if-not-present` on runners that run a single trusted project.

### Secure Version

```diff
 test:
   image:
-    name: registry.example.com/ci/node:20
-    pull_policy: if-not-present
+    name: registry.example.com/ci/node:20@sha256:0f0e0d0c0b0a09080706050403020100f0e0d0c0b0a09080706050403020100
+    pull_policy: always
   script: [npm test]
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Low](https://img.shields.io/badge/-Low-green?style=flat-square) | Needs another job on the same runner to plant the image. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Arbitrary image runs with this job's secrets. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | Jobs that share the runner and image name. |

## References

- GitLab Docs, "Configure how runners pull images", https://docs.gitlab.com/runner/executors/docker/#configure-how-runners-pull-images
- GitLab Docs, "Security for self-managed runners", https://docs.gitlab.com/runner/security/

Catalogue: RUN-16 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
