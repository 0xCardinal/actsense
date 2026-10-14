# Sensitive Files in Artifacts

## Description

A job lists credential files in `artifacts:paths`: `.env` files, private keys and certificates, kubeconfigs, Docker, npm, pip or netrc credentials, cloud credential files, or Terraform state and plans (which contain secrets in plain text). Artifacts are stored with the pipeline and can be downloaded by anyone with access to the job.

## Vulnerable Instance

- An `artifacts:paths` entry matches `.env*`, `*.pem`, `*.key`, `*.p12`, `id_rsa`, `kubeconfig`, `.kube/`, `.docker/config.json`, `.npmrc`, `.pypirc`, `.netrc`, `credentials.json`, `*.tfstate`, `*.tfplan` or `terraform.tfvars`.

```yaml
plan:
  script:
    - terraform plan -out=plan.tfplan
  artifacts:
    paths: [plan.tfplan, .env]
```

## Mitigation Strategies

1. **Remove them from artifacts**
   Never upload credential files.

2. **Rotate exposed secrets**
   Anything already uploaded is exposed for the artifact's lifetime.

3. **Restrict necessary artifacts**
   If a plan must pass between jobs, set `artifacts:access: none` or `maintainer` and a short `expire_in`, and use GitLab's Terraform integration for state.

### Secure Version

```diff
 plan:
   script:
     - terraform plan -out=plan.tfplan
   artifacts:
-    paths: [plan.tfplan, .env]
+    paths: [plan.tfplan]
+    access: none
+    expire_in: 1 hour
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Downloadable by anyone with job access for the artifact's lifetime. |
| Risk | ![Critical](https://img.shields.io/badge/-Critical-red?style=flat-square) | Direct credential disclosure. |
| Blast radius | ![Wide](https://img.shields.io/badge/-Wide-yellow?style=flat-square) | Infrastructure and services the credentials reach. |

## References

- GitLab Docs, "Job artifacts", https://docs.gitlab.com/ci/jobs/job_artifacts/
- MITRE, "CWE-532: Insertion of Sensitive Information into Log File", https://cwe.mitre.org/data/definitions/532.html

Catalogue: ART-04 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
