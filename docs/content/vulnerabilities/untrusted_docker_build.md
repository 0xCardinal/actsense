# Untrusted Docker Build

## Description

Building a container image runs every `RUN` instruction in the Dockerfile on the build host. When a privileged workflow (`pull_request_target`, `workflow_run`, `issue_comment`) checks out a fork's pull request and then runs `docker build`, `docker buildx build`, `docker compose build`, `buildah`, `kaniko`, `nerdctl` or `podman build` (or `docker/build-push-action`) on it, the attacker writes those instructions. They run on the runner with its network, often the Docker socket, and any build arguments or `--secret` mounts the workflow passes, which is code execution in a privileged context even when no script in the workflow runs the pull request's code directly. [^gh_pwn]

## Vulnerable Instance

- The workflow runs on `pull_request_target`, `workflow_run` or `issue_comment`.
- A job checks out the pull request's code, then builds an image from it.

```yaml
on: pull_request_target
jobs:
  image:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: docker/login-action@v3
        with:
          registry: ghcr.io
          username: ${{ github.actor }}
          password: ${{ secrets.GITHUB_TOKEN }}
      - run: docker build -t ghcr.io/acme/app:pr-${{ github.event.number }} .
```

## Mitigation Strategies

1. **Build pull request images under `pull_request`**: It has no secrets and a read-only token for forks.
2. **Push from a separate trusted workflow**: Have a `workflow_run` job download the built image as an artifact, verify it, and push it without running anything from it.
3. **Never pass secrets to builds of untrusted code**: No registry logins, `--secret` mounts or credential build arguments.

### Secure Version

```diff
-on: pull_request_target
+on: pull_request
 jobs:
   image:
     runs-on: ubuntu-latest
+    permissions:
+      contents: read
     steps:
       - uses: actions/checkout@v4
-        with:
-          ref: ${{ github.event.pull_request.head.sha }}
-      - uses: docker/login-action@v3
-        with:
-          registry: ghcr.io
-          username: ${{ github.actor }}
-          password: ${{ secrets.GITHUB_TOKEN }}
       - run: docker build -t app:pr .
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Any fork can edit the Dockerfile. |
| Risk | ![Critical](https://img.shields.io/badge/-Critical-red?style=flat-square) | Code execution with the workflow's secrets, registry credentials and token. |
| Blast radius | ![Wide](https://img.shields.io/badge/-Wide-yellow?style=flat-square) | Pushed images and leaked registry credentials reach every consumer of the image. |

## References

- GitHub Security Lab, "Keeping your GitHub Actions and workflows secure: Preventing pwn requests," https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/ [^gh_pwn]
- Docker Docs, "Dockerfile reference: RUN," https://docs.docker.com/reference/dockerfile/#run

---

[^gh_pwn]: GitHub Security Lab, "Preventing pwn requests," https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/
