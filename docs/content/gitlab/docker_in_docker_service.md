# Docker-in-Docker Service

## Description

A job runs a `docker:dind` service. Docker-in-Docker only works when the runner starts containers in privileged mode, which gives the job root-equivalent access to the runner host. On a shared or long-lived runner that host also runs other jobs and projects, so code in this job, including code from a merge request, can tamper with them or read their data.

## Vulnerable Instance

- A job's `services:` (directly or through `default:`) includes an image matching `dind`.

```yaml
build-image:
  image: docker:27
  services:
    - docker:27-dind
  script:
    - docker build -t "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA" .
```

## Mitigation Strategies

1. **Build without a privileged daemon**
   Use a rootless builder such as Buildah or BuildKit in rootless mode.

2. **Isolate DinD if you must use it**
   Run it only on a dedicated, ephemeral runner (one VM per job) used by no other project.

3. **Keep untrusted code off it**
   Do not run DinD jobs for merge requests from untrusted contributors.

### Secure Version

```diff
 build-image:
-  image: docker:27
-  services:
-    - docker:27-dind
+  image: quay.io/buildah/stable:v1.37
   script:
-    - docker build -t "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA" .
+    - buildah build --isolation chroot -t "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA" .
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Exploiting it needs code execution in the job, which merge requests often provide. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Root on the runner host. |
| Blast radius | ![Host-wide](https://img.shields.io/badge/-Host--wide-red?style=flat-square) | Every job and secret that passes through that runner. |

## References

- GitLab Docs, "Use Docker to build Docker images", https://docs.gitlab.com/ci/docker/using_docker_build/
- GitLab Docs, "Security for self-managed runners", https://docs.gitlab.com/runner/security/
- MITRE, "CWE-250: Execution with Unnecessary Privileges", https://cwe.mitre.org/data/definitions/250.html

Catalogue: RUN-17 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
