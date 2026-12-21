# Hardcoded Secret

## Description

A credential with a recognisable format is written into the CI configuration: a GitLab personal access, trigger, deploy or runner token, a GitHub, Slack, Stripe, Google or npm token, or a private key. Anyone who can read the repository, its forks or its history can use it, and deleting the line does not remove it from history.

## Vulnerable Instance

- A value anywhere in `.gitlab-ci.yml` matches a known token format (`glpat-`, `glptt-`, `gldt-`, `glrt-`, `ghp_`, `xoxb-`, `sk_live_`, `AIza`, `npm_`, `-----BEGIN ... PRIVATE KEY-----`).

```yaml
trigger-deploy:
  script:
    - curl -X POST -F token=glptt-EXAMPLE-TRIGGER-TOKEN -F ref=main https://gitlab.example.com/api/v4/projects/42/trigger/pipeline
```

## Mitigation Strategies

1. **Revoke the credential now**
   Assume it is compromised: revoke or rotate it in the issuing system before anything else.

2. **Store it as a CI/CD variable**
   Add the replacement as a masked, hidden and protected variable, or fetch it from an external secrets manager.

3. **Clean history and add detection**
   Remove the value from history if possible and enable secret detection with push protection.

### Secure Version

```diff
 trigger-deploy:
   script:
-    - curl -X POST -F token=glptt-EXAMPLE-TRIGGER-TOKEN -F ref=main https://gitlab.example.com/api/v4/projects/42/trigger/pipeline
+    - curl -X POST -F "token=$DEPLOY_TRIGGER_TOKEN" -F ref=main https://gitlab.example.com/api/v4/projects/42/trigger/pipeline
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | The credential is readable by everyone with repository access. |
| Risk | ![Critical](https://img.shields.io/badge/-Critical-red?style=flat-square) | Direct use of the credential's access. |
| Blast radius | ![Wide](https://img.shields.io/badge/-Wide-yellow?style=flat-square) | Whatever the credential can reach, often beyond this project. |

## References

- GitLab Docs, "GitLab CI/CD variables", https://docs.gitlab.com/ci/variables/
- GitLab Docs, "Secret detection", https://docs.gitlab.com/user/application_security/secret_detection/
- MITRE, "CWE-798: Use of Hard-coded Credentials", https://cwe.mitre.org/data/definitions/798.html

Catalogue: SEC-01, SEC-17 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
