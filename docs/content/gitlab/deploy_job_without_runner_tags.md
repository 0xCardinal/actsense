# Deploy Job Without Runner Tags

## Description

A job that deploys to an environment sets no runner `tags`, so it runs on any runner that accepts untagged jobs. Those are often shared runners that also execute other projects' and merge requests' code. Deployments should run on dedicated, protected runners selected by a tag that no other job uses.

## Vulnerable Instance

- The job has an `environment` it deploys to (not `action: stop`).
- The job has no `tags`.

```yaml
deploy:
  environment: production
  script: [./deploy.sh]
```

## Mitigation Strategies

1. **Use dedicated deploy runners**
   Register runners for deployments only, with a unique tag.

2. **Protect them**
   Mark those runners protected so only protected branches can use them, and turn off 'Run untagged jobs'.

3. **Tag the job**
   Add the deploy runner's tag to the job.

### Secure Version

```diff
 deploy:
   environment: production
+  tags: [prod-deploy]
   script: [./deploy.sh]
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Untagged jobs land on whatever runners are available. |
| Risk | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Deployment credentials meet a runner shared with less trusted work. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | The deployment target and the shared runner. |

## References

- GitLab Docs, "Configuring runners", https://docs.gitlab.com/ci/runners/configure_runners/
- GitLab Docs, "Security for self-managed runners", https://docs.gitlab.com/runner/security/
- GitLab Docs, "Protected environments", https://docs.gitlab.com/ci/environments/protected_environments/

Catalogue: RUN-14, RUN-15 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
