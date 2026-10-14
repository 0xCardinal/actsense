# Hardcoded Cloud Credentials

## Description

A literal AWS access key, AWS secret access key or Azure client secret is written into the configuration's variables or scripts. Cloud keys reach outside GitLab: anyone who reads the repository can use the cloud account with that key's permissions until it is revoked.

## Vulnerable Instance

- A value contains an AWS access key ID (`AKIA...` or `ASIA...`).
- Or `AWS_SECRET_ACCESS_KEY` / `AZURE_CLIENT_SECRET` is set to a literal value, or assigned literally in a script.

```yaml
deploy:
  variables:
    AWS_ACCESS_KEY_ID: AKIAABCDEFGHIJKLMNOP
    AWS_SECRET_ACCESS_KEY: wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY
  script:
    - aws s3 sync dist s3://my-bucket
```

## Mitigation Strategies

1. **Revoke the key**
   Deactivate it in the cloud console and review its recent activity.

2. **Use OIDC instead of keys**
   Request an `id_tokens:` token in the job and exchange it for short-lived credentials.

3. **If a key is unavoidable**
   Store it as a masked, protected CI/CD variable limited to the environment that needs it.

### Secure Version

```diff
 deploy:
-  variables:
-    AWS_ACCESS_KEY_ID: AKIAABCDEFGHIJKLMNOP
-    AWS_SECRET_ACCESS_KEY: wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY
+  id_tokens:
+    AWS_ID_TOKEN:
+      aud: https://sts.amazonaws.com
   script:
+    - ./ci/assume-role.sh "$AWS_ID_TOKEN"   # aws sts assume-role-with-web-identity
     - aws s3 sync dist s3://my-bucket
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Readable by everyone with repository access, including through forks and history. |
| Risk | ![Critical](https://img.shields.io/badge/-Critical-red?style=flat-square) | Direct access to cloud resources. |
| Blast radius | ![Wide](https://img.shields.io/badge/-Wide-yellow?style=flat-square) | The cloud account, outside GitLab's controls. |

## References

- GitLab Docs, "Connect to cloud services", https://docs.gitlab.com/ci/cloud_services/
- GitLab Docs, "OpenID Connect (OIDC) authentication using ID tokens", https://docs.gitlab.com/ci/secrets/id_token_authentication/
- MITRE, "CWE-798: Use of Hard-coded Credentials", https://cwe.mitre.org/data/definitions/798.html

Catalogue: SEC-02 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
