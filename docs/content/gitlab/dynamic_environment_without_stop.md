# Dynamic Environment Without Stop

## Description

A job creates a per-branch environment (its name contains a variable, such as `review/$CI_COMMIT_REF_SLUG`) with neither an `on_stop` job nor `auto_stop_in`. Review apps keep running, with their credentials, data and public endpoints, long after the branch is merged or abandoned.

## Vulnerable Instance

- The job deploys to an environment whose name contains `$`.
- The environment has no `on_stop` and no `auto_stop_in`.

```yaml
review:
  environment:
    name: review/$CI_COMMIT_REF_SLUG
    url: https://$CI_COMMIT_REF_SLUG.review.example.com
  script: [./deploy-review.sh]
```

## Mitigation Strategies

1. **Add a stop job**
   Point `environment:on_stop` at a job that tears the environment down.

2. **Expire automatically**
   Set `auto_stop_in:` (for example `1 week`).

3. **Scope its credentials**
   Give review environments their own short-lived credentials.

### Secure Version

```diff
 review:
   environment:
     name: review/$CI_COMMIT_REF_SLUG
     url: https://$CI_COMMIT_REF_SLUG.review.example.com
+    on_stop: stop_review
+    auto_stop_in: 1 week
   script: [./deploy-review.sh]
+
+stop_review:
+  environment:
+    name: review/$CI_COMMIT_REF_SLUG
+    action: stop
+  when: manual
+  script: [./teardown-review.sh]
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Every merge request leaves an environment behind. |
| Risk | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Forgotten services with live credentials and endpoints. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | The review infrastructure. |

## References

- GitLab Docs, "Environments", https://docs.gitlab.com/ci/environments/

Catalogue: DEP-09 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
