# Deploy Job Downloads All Artifacts

## Description

A deploy job sets neither `needs` nor `dependencies`, so it downloads the artifacts of every job in earlier stages. Any of those jobs can then place files into the deployment's workspace, including jobs that run less trusted code.

## Vulnerable Instance

- The job deploys to an environment.
- It has no `needs:` and no `dependencies:`.

```yaml
deploy:
  stage: deploy
  environment: production
  script: [./deploy.sh dist/]
```

## Mitigation Strategies

1. **Name the producers**
   List the jobs whose artifacts the deployment uses with `needs:`.

2. **Download nothing when nothing is needed**
   Set `dependencies: []`.

### Secure Version

```diff
 deploy:
   stage: deploy
   environment: production
+  needs: [build]
   script: [./deploy.sh dist/]
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Low](https://img.shields.io/badge/-Low-green?style=flat-square) | Needs a malicious or compromised earlier job. |
| Risk | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Unexpected files enter the deployment. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | The deployment target. |

## References

- GitLab Docs, "CI/CD YAML syntax reference", https://docs.gitlab.com/ci/yaml/
- GitLab Docs, "Job artifacts", https://docs.gitlab.com/ci/jobs/job_artifacts/

Catalogue: ART-06 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
