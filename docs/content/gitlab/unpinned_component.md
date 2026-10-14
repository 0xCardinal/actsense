# Unpinned Component

## Description

A CI/CD component is included at `~latest`, a branch, or a partial version. The component's code changes whenever its project publishes a release or pushes to that branch, and it runs with this pipeline's variables and job token. Only a full release version or a commit SHA fixes what runs.

## Vulnerable Instance

- `include:component` ends in `@~latest`, a branch name, a partial version such as `@1.2`, or has no version.

```yaml
include:
  - component: gitlab.com/acme/components/build@~latest
```

## Mitigation Strategies

1. **Pin a release or SHA**
   Use a full version (`@1.4.2`) or a commit SHA.

2. **Review upgrades**
   Read the component's changes, including any images it uses, before bumping the version.

### Secure Version

```diff
 include:
-  - component: gitlab.com/acme/components/build@~latest
+  - component: gitlab.com/acme/components/build@1.4.2
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Requires a malicious or broken release of the component. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Third-party code runs with the pipeline's credentials. |
| Blast radius | ![Wide](https://img.shields.io/badge/-Wide-yellow?style=flat-square) | Every project using the component. |

## References

- GitLab Docs, "CI/CD components", https://docs.gitlab.com/ci/components/
- MITRE, "CWE-829: Inclusion of Functionality from Untrusted Control Sphere", https://cwe.mitre.org/data/definitions/829.html

Catalogue: SC-04 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
