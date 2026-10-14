# Deploy Without Resource Group

## Description

A deploy job has no `resource_group`. Two pipelines can then deploy to the same environment at the same time, or an older pipeline can finish after a newer one and roll production back to code that was already replaced, possibly reintroducing a fixed vulnerability. Review apps and other per-branch environments are not reported.

## Vulnerable Instance

- The job deploys to a fixed (non-dynamic, non-review) environment.
- It sets no `resource_group`.

```yaml
deploy:
  environment: production
  script: [./deploy.sh]
```

## Mitigation Strategies

1. **Serialise deployments**
   Set `resource_group:` to the environment name.

2. **Block outdated jobs**
   Turn on 'Prevent outdated deployment jobs' in the project's CI/CD settings.

### Secure Version

```diff
 deploy:
   environment: production
+  resource_group: production
   script: [./deploy.sh]
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Happens whenever pipelines overlap. |
| Risk | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Out-of-order or concurrent deployments. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | The environment. |

## References

- GitLab Docs, "Resource group", https://docs.gitlab.com/ci/resource_groups/
- GitLab Docs, "Deployment safety", https://docs.gitlab.com/ci/environments/deployment_safety/

Catalogue: DEP-05 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
