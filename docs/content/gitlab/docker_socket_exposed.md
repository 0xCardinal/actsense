# Docker Socket Exposed

## Description

A job talks to the runner host's Docker daemon through `/var/run/docker.sock`, set as `DOCKER_HOST` or used directly in the script. Anyone with access to that socket can start a privileged container that mounts the host filesystem, which is root on the runner and control of every other job running there.

## Vulnerable Instance

- A job variable contains `docker.sock`, or a script references `/var/run/docker.sock`.

```yaml
build:
  variables:
    DOCKER_HOST: unix:///var/run/docker.sock
  script:
    - docker build -t app .
```

## Mitigation Strategies

1. **Do not share the host daemon**
   Remove socket bind mounts from runner configuration and jobs.

2. **Build rootless**
   Use Buildah, Kaniko-style builders or rootless BuildKit.

3. **Isolate the runner**
   If a host daemon is unavoidable, dedicate an ephemeral runner to that single trusted project.

### Secure Version

```diff
 build:
-  variables:
-    DOCKER_HOST: unix:///var/run/docker.sock
+  image: quay.io/buildah/stable:v1.37
   script:
-    - docker build -t app .
+    - buildah build --isolation chroot -t app .
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Any command in the job can use the socket. |
| Risk | ![Critical](https://img.shields.io/badge/-Critical-red?style=flat-square) | Root on the runner host. |
| Blast radius | ![Host-wide](https://img.shields.io/badge/-Host--wide-red?style=flat-square) | All workloads and credentials on the runner. |

## References

- GitLab Docs, "Security for self-managed runners", https://docs.gitlab.com/runner/security/
- GitLab Docs, "Use Docker to build Docker images", https://docs.gitlab.com/ci/docker/using_docker_build/
- MITRE, "CWE-250: Execution with Unnecessary Privileges", https://cwe.mitre.org/data/definitions/250.html

Catalogue: RUN-04 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
