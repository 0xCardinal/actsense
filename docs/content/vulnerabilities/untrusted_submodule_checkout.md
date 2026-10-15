# Untrusted Submodule Checkout

## Description

A pull request can edit `.gitmodules`, so it chooses the URLs that a submodule fetch connects to. When a privileged workflow (`pull_request_target`, `workflow_run`, `issue_comment`) checks out the pull request with `submodules: true`/`recursive`, or runs `git submodule update` on it, the runner fetches whatever the attacker names:

- **Server-side request forgery**: `http://169.254.169.254/...`, internal package registries, or the Kubernetes API reachable from a self-hosted runner.
- **Credential exposure**: git sends the credentials it is configured with for a matching host. `actions/checkout` persists the `GITHUB_TOKEN` as an `http.extraheader` for the server, and workflows that rewrite URLs with `url.<token-url>.insteadOf` apply the token to every matching submodule URL, including repositories the attacker owns. [^checkout_submodules]

actsense reports **critical** under `pull_request_target` when the checkout persists credentials, and **high** otherwise.

## Vulnerable Instance

```yaml
on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          submodules: recursive
```

## Mitigation Strategies

1. **Do not fetch submodules of untrusted code in privileged workflows**.
2. **Use the base branch's `.gitmodules`**: Fetch submodules from the trusted commit, then check out the pull request's own files without them.
3. **Do not persist credentials**: `persist-credentials: false`, and never rewrite git URLs with a token in these jobs.
4. **Restrict egress** from runners so they cannot reach metadata endpoints or internal services.

### Secure Version

```diff
 on: pull_request_target
 jobs:
   build:
     runs-on: ubuntu-latest
     steps:
       - uses: actions/checkout@v4
         with:
           ref: ${{ github.event.pull_request.head.sha }}
-          submodules: recursive
+          submodules: false
+          persist-credentials: false
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Requires submodule fetching of pull request code in a privileged workflow. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Internal network access from the runner and possible token disclosure. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | Bounded by what the runner can reach and the token's scope. |

## References

- actions/checkout, "Usage: submodules and persist-credentials," https://github.com/actions/checkout#usage [^checkout_submodules]
- Git documentation, "gitmodules," https://git-scm.com/docs/gitmodules

---

[^checkout_submodules]: actions/checkout README, https://github.com/actions/checkout#usage
