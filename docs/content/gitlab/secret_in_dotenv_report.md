# Secret in dotenv Report

## Description

A job writes a credential into the file it publishes as an `artifacts:reports:dotenv` report. The file is stored as a job artifact and its values become variables in later jobs, so the secret outlives the job, is downloadable with the artifacts and spreads to every job that consumes the report, none of which treats it as masked.

## Vulnerable Instance

- The job declares `artifacts:reports:dotenv`.
- A script line writes a credential variable into that file (`>>` or `>`).

```yaml
login:
  script:
    - echo "API_TOKEN=$(./get-token.sh)" >> build.env
    - echo "DEPLOY_TOKEN=$DEPLOY_TOKEN" >> build.env
  artifacts:
    reports:
      dotenv: build.env
```

## Mitigation Strategies

1. **Keep secrets out of dotenv**
   Pass only non-sensitive values (versions, URLs, IDs) through dotenv reports.

2. **Give each job its own secret**
   Have the consuming job read the credential from a protected CI/CD variable or a secrets manager.

3. **Restrict artifact access**
   Use `artifacts:access` for any report that must stay.

### Secure Version

```diff
 login:
   script:
-    - echo "DEPLOY_TOKEN=$DEPLOY_TOKEN" >> build.env
+    - echo "APP_VERSION=$(cat VERSION)" >> build.env
   artifacts:
     reports:
       dotenv: build.env
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Anyone who can download artifacts can read the file. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Credential disclosure and persistence after the job. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | Every job and user that can read the report. |

## References

- GitLab Docs, "GitLab CI/CD artifacts reports types: dotenv", https://docs.gitlab.com/ci/yaml/artifacts_reports/#artifactsreportsdotenv
- GitLab Docs, "Job artifacts", https://docs.gitlab.com/ci/jobs/job_artifacts/
- MITRE, "CWE-532: Insertion of Sensitive Information into Log File", https://cwe.mitre.org/data/definitions/532.html

Catalogue: SEC-14 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
