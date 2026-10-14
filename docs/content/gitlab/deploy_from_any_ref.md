# Deploy from Any Ref

## Description

A job that deploys to production is not limited to the default branch, tags or protected refs: it has no `rules`/`only` that restrict it, or its rules allow merge request pipelines. Code on any branch can then reach the production deployment and its credentials. A protected environment with deployment approval also limits this, but those are project settings actsense cannot see.

## Vulnerable Instance

- The job deploys to an environment named like `production`, `prod` or `live`, or with `deployment_tier: production`.
- Its rules can add it for refs other than `$CI_DEFAULT_BRANCH`, `$CI_COMMIT_TAG` or `$CI_COMMIT_REF_PROTECTED`, or for merge request pipelines.

```yaml
deploy:
  environment: production
  script: [./deploy.sh]
```

## Mitigation Strategies

1. **Restrict the job**
   Add rules that allow only the default branch or tags, ending with `when: never`.

2. **Protect the environment**
   Mark `production` protected and require deployment approval.

3. **Use protected runners**
   Run deployments on runners that only accept protected refs.

### Secure Version

```diff
 deploy:
   environment: production
+  rules:
+    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
+    - when: never
   script: [./deploy.sh]
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Any developer who can push a branch can run the job, unless project settings block it. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Unreviewed code deployed to production. |
| Blast radius | ![Wide](https://img.shields.io/badge/-Wide-yellow?style=flat-square) | Production and its data. |

## References

- GitLab Docs, "Protected environments", https://docs.gitlab.com/ci/environments/protected_environments/
- GitLab Docs, "Specify when jobs run with rules", https://docs.gitlab.com/ci/jobs/job_rules/
- GitLab Docs, "Deployment safety", https://docs.gitlab.com/ci/environments/deployment_safety/

Catalogue: DEP-04 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
