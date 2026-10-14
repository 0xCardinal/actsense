# Registry Password on Command Line

## Description

A job logs in to a container registry with `docker login -p` (or `--password`, and the same for podman, buildah, skopeo, crane and `helm registry login`). The password appears in the process list of the runner, in shell traces and, when written literally, in the repository. Docker itself warns against the flag.

## Vulnerable Instance

- A script runs a registry `login` with `-p` or `--password` and without `--password-stdin`.

```yaml
build:
  script:
    - docker login -u "$CI_REGISTRY_USER" -p "$CI_REGISTRY_PASSWORD" "$CI_REGISTRY"
    - docker build -t "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA" .
```

## Mitigation Strategies

1. **Pass the password on stdin**
   `echo "$CI_REGISTRY_PASSWORD" | docker login -u "$CI_REGISTRY_USER" --password-stdin "$CI_REGISTRY"`.

2. **Use per-job credentials**
   Prefer `CI_REGISTRY_USER`/`CI_REGISTRY_PASSWORD` or the job token over stored registry passwords.

3. **Separate pull and push**
   Give jobs that only pull a read-only deploy token.

### Secure Version

```diff
 build:
   script:
-    - docker login -u "$CI_REGISTRY_USER" -p "$CI_REGISTRY_PASSWORD" "$CI_REGISTRY"
+    - echo "$CI_REGISTRY_PASSWORD" | docker login -u "$CI_REGISTRY_USER" --password-stdin "$CI_REGISTRY"
     - docker build -t "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA" .
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Process lists are visible to other processes on shared runners. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Registry credentials can push images. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | Everything that pulls from the registry. |

## References

- GitLab Docs, "Authenticate with the container registry", https://docs.gitlab.com/user/packages/container_registry/authenticate_with_container_registry/
- GitLab Docs, "Security for self-managed runners", https://docs.gitlab.com/runner/security/

Catalogue: TOK-09 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
