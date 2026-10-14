# Inconsistent Include Versions

## Description

The same project or component is included at two or more different refs or versions. Reviewers see one version while another also runs, and which one defines a job depends on include order, so upgrades and security fixes are easy to apply only partly.

## Vulnerable Instance

- Two `include:project` entries name the same project with different refs, or two components share a path with different versions.

```yaml
include:
  - project: platform/ci-templates
    ref: v2.1.0
    file: /build.yml
  - project: platform/ci-templates
    ref: v1.8.0
    file: /deploy.yml
```

## Mitigation Strategies

1. **Use one version**
   Include every file from a project at the same pinned ref.

2. **Upgrade together**
   Bump all includes of a project in one change.

### Secure Version

```diff
 include:
   - project: platform/ci-templates
     ref: v2.1.0
     file: /build.yml
   - project: platform/ci-templates
-    ref: v1.8.0
+    ref: v2.1.0
     file: /deploy.yml
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Low](https://img.shields.io/badge/-Low-green?style=flat-square) | Mostly a maintenance problem. |
| Risk | ![Low](https://img.shields.io/badge/-Low-green?style=flat-square) | Stale or unreviewed configuration runs. |
| Blast radius | ![Contained](https://img.shields.io/badge/-Contained-green?style=flat-square) | This pipeline. |

## References

- GitLab Docs, "Use CI/CD configuration from other files", https://docs.gitlab.com/ci/yaml/includes/
- GitLab Docs, "CI/CD components", https://docs.gitlab.com/ci/components/

Catalogue: SC-21 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
