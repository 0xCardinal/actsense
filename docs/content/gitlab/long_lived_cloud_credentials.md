# Long-Lived Cloud Credentials

## Description

A job authenticates to AWS, Azure or Google Cloud with static keys (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AZURE_CLIENT_SECRET`, `GOOGLE_APPLICATION_CREDENTIALS` and similar) and requests no OIDC ID token. The keys stay valid after the job ends, so one leak through a log, artifact or compromised dependency gives lasting cloud access. GitLab can issue a short-lived, signed ID token per job instead.

## Vulnerable Instance

- The job references or sets a static cloud credential variable.
- The job has no `id_tokens:`.

```yaml
deploy:
  script:
    - aws s3 sync dist "s3://$BUCKET" # uses AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY from CI/CD settings
    - echo "Using key ${AWS_ACCESS_KEY_ID:0:4}..."
```

## Mitigation Strategies

1. **Request an ID token**
   Add `id_tokens:` with the audience your cloud provider expects.

2. **Exchange it for short-lived credentials**
   Use AWS `AssumeRoleWithWebIdentity`, Azure workload identity federation or GCP workload identity federation.

3. **Scope the trust policy**
   Allow only this project, and for production roles only protected branches or environments, using the token's claims.

4. **Delete the static keys**
   Remove them from CI/CD settings once the job uses OIDC.

### Secure Version

```diff
 deploy:
+  id_tokens:
+    AWS_ID_TOKEN:
+      aud: https://sts.amazonaws.com
   script:
+    - ./ci/assume-role.sh "$AWS_ID_TOKEN"
     - aws s3 sync dist "s3://$BUCKET"
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Static keys leak through logs, artifacts and compromised dependencies. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | A leaked key keeps working until someone rotates it. |
| Blast radius | ![Wide](https://img.shields.io/badge/-Wide-yellow?style=flat-square) | Cloud resources outside GitLab. |

## References

- GitLab Docs, "OpenID Connect (OIDC) authentication using ID tokens", https://docs.gitlab.com/ci/secrets/id_token_authentication/
- GitLab Docs, "Connect to cloud services", https://docs.gitlab.com/ci/cloud_services/
- OWASP, "Top 10 CI/CD Security Risks", https://owasp.org/www-project-top-10-ci-cd-security-risks/

Catalogue: SEC-03 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
