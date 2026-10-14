# Full Git History

## Description

The pipeline or a job sets `GIT_DEPTH: 0`, so the runner fetches the complete repository history. Secrets that were committed and later removed are still in that history, and a compromised job, a leaked workspace or a broad artifact exposes all of it. Most jobs only need the current commit.

## Vulnerable Instance

- `GIT_DEPTH` is set to `0` in top-level or job `variables:`.

```yaml
variables:
  GIT_DEPTH: 0

build:
  script:
    - make
```

## Mitigation Strategies

1. **Keep shallow clones**
   Leave the project default depth, or set a small `GIT_DEPTH`.

2. **Fetch history only where needed**
   Set `GIT_DEPTH: 0` only on the jobs that need it, such as changelog generation.

3. **Clean the history**
   If secrets were ever committed, rotate them; a shallow clone does not make them safe.

### Secure Version

```diff
-variables:
-  GIT_DEPTH: 0
-
 build:
   script:
     - make
+
+changelog:
+  variables:
+    GIT_DEPTH: 0
+  script:
+    - ./generate-changelog.sh
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Low](https://img.shields.io/badge/-Low-green?style=flat-square) | Exposure needs a compromised job or leaked workspace. |
| Risk | ![Low](https://img.shields.io/badge/-Low-green?style=flat-square) | Historic secrets and removed code become reachable. |
| Blast radius | ![Contained](https://img.shields.io/badge/-Contained-green?style=flat-square) | The repository's own history. |

## References

- GitLab Docs, "Configuring runners", https://docs.gitlab.com/ci/runners/configure_runners/
- GitLab Docs, "Secret detection", https://docs.gitlab.com/user/application_security/secret_detection/

Catalogue: WF-17 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
