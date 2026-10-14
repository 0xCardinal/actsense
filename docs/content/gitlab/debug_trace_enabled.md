# Debug Trace Enabled

## Description

`CI_DEBUG_TRACE` or `CI_DEBUG_SERVICES` is set to `true` in the configuration. Debug tracing prints every command with its expanded variables into the job log, including secrets from CI/CD settings and masked variables, so every run leaks the job's credentials to anyone who can read its log.

## Vulnerable Instance

- `CI_DEBUG_TRACE` or `CI_DEBUG_SERVICES` is `"true"` in top-level or job `variables:`.

```yaml
variables:
  CI_DEBUG_TRACE: "true"

deploy:
  script:
    - ./deploy.sh
```

## Mitigation Strategies

1. **Remove it from the configuration**
   Never commit debug tracing.

2. **Debug one run at a time**
   Set the variable for a single manual run, then delete that job log.

3. **Rotate exposed secrets**
   Any secret the job had access to while tracing was on has been written to logs.

### Secure Version

```diff
-variables:
-  CI_DEBUG_TRACE: "true"
-
 deploy:
   script:
     - ./deploy.sh
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Every run with tracing writes secrets to the log. |
| Risk | ![Critical](https://img.shields.io/badge/-Critical-red?style=flat-square) | All job secrets are exposed at once. |
| Blast radius | ![Wide](https://img.shields.io/badge/-Wide-yellow?style=flat-square) | Every credential available to the traced jobs. |

## References

- GitLab Docs, "GitLab CI/CD variables", https://docs.gitlab.com/ci/variables/
- MITRE, "CWE-532: Insertion of Sensitive Information into Log File", https://cwe.mitre.org/data/definitions/532.html

Catalogue: SEC-10 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
