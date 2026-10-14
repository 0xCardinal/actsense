# Include Ref from Variable

## Description

An `include: project` or a `trigger:` job takes its ref or branch from a variable or input. Whoever controls that value chooses which code the pipeline includes or which branch runs downstream, which bypasses the review of the configuration that the pipeline appears to use.

## Vulnerable Instance

- `include:project` has a `ref:` containing `$` (a variable or `$[[ inputs ]]`).
- Or a trigger job's `trigger:branch` contains `$`.

```yaml
include:
  - project: platform/ci-templates
    ref: $[[ inputs.template_ref ]]
    file: /build.yml
```

## Mitigation Strategies

1. **Pin to a commit**
   Use a fixed, full commit SHA for `ref:`.

2. **Offer fixed choices**
   If callers must pick a version, use input `options:` and map each option to a reviewed SHA.

3. **Trigger protected branches**
   Point `trigger:branch` at a fixed protected branch.

### Secure Version

```diff
 include:
   - project: platform/ci-templates
-    ref: $[[ inputs.template_ref ]]
+    ref: 0123456789abcdef0123456789abcdef01234567
     file: /build.yml
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Requires control of the variable or input. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Arbitrary configuration or code from any ref runs in the pipeline. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | All jobs defined by the included file. |

## References

- GitLab Docs, "Use CI/CD configuration from other files", https://docs.gitlab.com/ci/yaml/includes/
- GitLab Docs, "Downstream pipelines", https://docs.gitlab.com/ci/pipelines/downstream_pipelines/
- MITRE, "CWE-829: Inclusion of Functionality from Untrusted Control Sphere", https://cwe.mitre.org/data/definitions/829.html

Catalogue: WF-18 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
