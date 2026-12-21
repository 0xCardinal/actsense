# Secret in CI Variables

## Description

A variable whose name marks it as a credential (`*_PASSWORD`, `*_TOKEN`, `*_SECRET`, `*_API_KEY` and similar) is set to a literal value in `.gitlab-ci.yml`. The file is repository content: everyone with read access sees the value, it stays in history, and GitLab does not mask values defined there.

## Vulnerable Instance

- A top-level or job `variables:` entry has a secret-looking name.
- Its value is a literal (not a `$VARIABLE` reference) of six or more characters, and not an obvious placeholder.

```yaml
variables:
  DB_PASSWORD: s3cr3t-prod-password

test:
  script:
    - psql "postgres://app:$DB_PASSWORD@db/app" -c 'select 1'
```

## Mitigation Strategies

1. **Move it to CI/CD settings**
   Define the variable in the project or group settings as masked, hidden and protected.

2. **Rotate the value**
   It has been exposed through the repository.

3. **Use a secrets manager**
   Fetch high-value secrets at runtime with `secrets:` or an external vault.

### Secure Version

```diff
-variables:
-  DB_PASSWORD: s3cr3t-prod-password
-
 test:
   script:
     - psql "postgres://app:$DB_PASSWORD@db/app" -c 'select 1'  # DB_PASSWORD from masked CI/CD settings
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Readable by everyone with repository access. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Direct use of the credential. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | Whatever the credential protects. |

## References

- GitLab Docs, "GitLab CI/CD variables", https://docs.gitlab.com/ci/variables/
- MITRE, "CWE-798: Use of Hard-coded Credentials", https://cwe.mitre.org/data/definitions/798.html

Catalogue: SEC-04 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
