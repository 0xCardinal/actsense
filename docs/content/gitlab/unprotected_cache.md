# Unprotected Cache

## Description

A job sets `cache:unprotect: true`. By default GitLab keeps separate caches for protected and unprotected refs; this option merges them, so jobs on any branch, including developers' merge requests, can write cache entries that protected-branch jobs then restore. A poisoned `node_modules` or tool cache runs in release and deploy jobs.

## Vulnerable Instance

- A job's `cache` (or one entry in a list of caches) sets `unprotect: true`.

```yaml
build:
  script: [npm ci, npm run build]
  cache:
    key: deps
    unprotect: true
    paths: [node_modules/]
```

## Mitigation Strategies

1. **Keep caches separated**
   Remove `unprotect: true`.

2. **Do not trust caches in release jobs**
   Install dependencies from pinned sources in jobs that sign, publish or deploy.

### Secure Version

```diff
 build:
   script: [npm ci, npm run build]
   cache:
     key: deps
-    unprotect: true
     paths: [node_modules/]
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Any developer can push a branch that writes the cache. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Code execution in protected-branch jobs. |
| Blast radius | ![Wide](https://img.shields.io/badge/-Wide-yellow?style=flat-square) | Releases and deployments built from the poisoned cache. |

## References

- GitLab Docs, "Caching in GitLab CI/CD", https://docs.gitlab.com/ci/caching/
- OWASP, "Top 10 CI/CD Security Risks", https://owasp.org/www-project-top-10-ci-cd-security-risks/

Catalogue: ART-07 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
