# Forwarded Pipeline Variables

## Description

A trigger job sets `trigger:forward:pipeline_variables: true`, which passes every variable set when the upstream pipeline was created (from a manual run, a trigger token, a schedule or the API) to the downstream pipeline. The downstream project may have different maintainers, runners and protections, and those values can override its own variables.

## Vulnerable Instance

- A job uses `trigger:` to start a child or multi-project pipeline.
- It sets `forward: pipeline_variables: true`.

```yaml
deploy-infra:
  trigger:
    project: platform/infrastructure
    forward:
      pipeline_variables: true
```

## Mitigation Strategies

1. **Forward nothing by default**
   Remove `pipeline_variables: true` (it defaults to `false`).

2. **Pass explicit values**
   Send only what the downstream pipeline needs through `trigger:inputs` or job `variables:`.

3. **Never forward secrets**
   Let each project get its own credentials instead of receiving them from upstream.

### Secure Version

```diff
 deploy-infra:
   trigger:
     project: platform/infrastructure
-    forward:
-      pipeline_variables: true
+    inputs:
+      environment: production
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Requires someone to set variables when running the upstream pipeline. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Variables override downstream configuration or leak into another project. |
| Blast radius | ![Wide](https://img.shields.io/badge/-Wide-yellow?style=flat-square) | Crosses a project boundary. |

## References

- GitLab Docs, "Downstream pipelines", https://docs.gitlab.com/ci/pipelines/downstream_pipelines/
- GitLab Docs, "GitLab CI/CD variables", https://docs.gitlab.com/ci/variables/

Catalogue: WF-13 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
