# Untrusted Artifact to Deploy

## Description

A deploy job consumes artifacts (through `needs` or `dependencies`) from a job that also runs in merge request pipelines. That job runs the merge request's code, so the merge request's author decides what the artifact contains. Deploying it gives unreviewed code access to the deployment target and its credentials.

## Vulnerable Instance

- The job deploys to an environment.
- A job it takes artifacts from has rules allowing `merge_request_event` (or `only: merge_requests`) and is not limited to the default branch, tags or protected refs.

```yaml
build:
  script: [make]
  artifacts:
    paths: [dist/]
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH

deploy:
  environment: production
  needs: [build]
  script: [./deploy.sh dist/]
```

## Mitigation Strategies

1. **Build release artifacts on trusted refs**
   Produce what you deploy in a job that runs only on the default branch or tags.

2. **Verify before deploying**
   Check a checksum or signature produced by a trusted job.

3. **Protect the environment**
   Require approval for production deployments.

### Secure Version

```diff
 build:
   script: [make]
   artifacts:
     paths: [dist/]
   rules:
     - if: $CI_PIPELINE_SOURCE == "merge_request_event"
     - if: $CI_COMMIT_BRANCH

+build-release:
+  script: [make]
+  artifacts:
+    paths: [dist/]
+  rules:
+    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
+
 deploy:
   environment: production
-  needs: [build]
+  needs: [build-release]
   script: [./deploy.sh dist/]
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Depends on rules allowing the deploy job and the producer in the same pipeline. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Unreviewed code reaches production. |
| Blast radius | ![Wide](https://img.shields.io/badge/-Wide-yellow?style=flat-square) | The production environment. |

## References

- GitLab Docs, "Specify when jobs run with rules", https://docs.gitlab.com/ci/jobs/job_rules/
- GitLab Docs, "Job artifacts", https://docs.gitlab.com/ci/jobs/job_artifacts/
- GitLab Docs, "Deployment safety", https://docs.gitlab.com/ci/environments/deployment_safety/

Catalogue: ART-05 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
