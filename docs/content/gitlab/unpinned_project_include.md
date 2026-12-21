# Unpinned Project Include

## Description

An `include: project` has no `ref` (so it follows the other project's default branch) or a branch or tag as its ref. Branches move with every push and tags can be deleted and recreated, so whoever can push to that project changes the jobs this pipeline runs, without any change here. Tags are reported as medium, branches and missing refs as high.

## Vulnerable Instance

- `include:project` without `ref:`, or with a ref that is not a full 40-character commit SHA.

```yaml
include:
  - project: platform/ci-templates
    ref: main
    file: /templates/build.yml
```

## Mitigation Strategies

1. **Pin to a full commit SHA**
   Use the 40-character SHA of the version you reviewed.

2. **Update deliberately**
   Change the SHA in a reviewed merge request, for example with a dependency bot.

3. **Protect the source project**
   Restrict who can push and tag in the template project.

### Secure Version

```diff
 include:
   - project: platform/ci-templates
-    ref: main
+    ref: 0123456789abcdef0123456789abcdef01234567  # v2.3.1
     file: /templates/build.yml
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Requires write access to the included project, or its compromise. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Arbitrary jobs run in this pipeline with its variables. |
| Blast radius | ![Wide](https://img.shields.io/badge/-Wide-yellow?style=flat-square) | Every project that includes the same file. |

## References

- GitLab Docs, "Use CI/CD configuration from other files", https://docs.gitlab.com/ci/yaml/includes/
- MITRE, "CWE-829: Inclusion of Functionality from Untrusted Control Sphere", https://cwe.mitre.org/data/definitions/829.html
- OWASP, "Top 10 CI/CD Security Risks", https://owasp.org/www-project-top-10-ci-cd-security-risks/

Catalogue: SC-01 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
