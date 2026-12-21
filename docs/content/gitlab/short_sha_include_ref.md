# Short SHA Include Ref

## Description

An `include: project` is pinned to an abbreviated commit SHA. A short SHA can become ambiguous as the repository grows, and a branch or tag with the same name takes precedence, so it does not guarantee which commit is included.

## Vulnerable Instance

- `include:project` has a `ref:` of 7 to 39 hexadecimal characters.

```yaml
include:
  - project: platform/ci-templates
    ref: 0123abc
    file: /templates/build.yml
```

## Mitigation Strategies

1. **Use the full SHA**
   Pin all 40 characters.

### Secure Version

```diff
 include:
   - project: platform/ci-templates
-    ref: 0123abc
+    ref: 0123abc456789def0123456789abcdef01234567
     file: /templates/build.yml
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Low](https://img.shields.io/badge/-Low-green?style=flat-square) | Needs a colliding ref to be created. |
| Risk | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Different configuration than the one reviewed. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | Jobs from the included file. |

## References

- GitLab Docs, "Use CI/CD configuration from other files", https://docs.gitlab.com/ci/yaml/includes/

Catalogue: SC-07 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
