# Secret Printed to Log

## Description

A job script echoes a credential (`$CI_JOB_TOKEN`, `$CI_REGISTRY_PASSWORD`, a `*_TOKEN` or `*_PASSWORD` variable), dumps the whole environment with `printenv`, `env` or `set`, or prints a kubeconfig. Masking only hides exact matches of variables marked as masked; transformed, unmasked or file-based values appear in the job log, which many project members can read and which is retained with the pipeline.

## Vulnerable Instance

- A script line starts with `echo` or `printf` and references a credential variable, without redirecting to a file or pipe.
- Or a line runs `printenv`, `env`, `export -p` or `set` on its own.
- Or a line runs `cat $KUBECONFIG` or `kubectl config view --raw`.

```yaml
debug:
  script:
    - echo "Token is $CI_JOB_TOKEN"
    - printenv
```

## Mitigation Strategies

1. **Never print credentials**
   Remove echo and environment dumps from jobs; print variable names, not values, when debugging.

2. **Pass secrets out of band**
   Give tools credentials through files or stdin (`--password-stdin`).

3. **Treat logged values as leaked**
   Rotate any secret that appeared in a log and restrict who can read job logs.

### Secure Version

```diff
 debug:
   script:
-    - echo "Token is $CI_JOB_TOKEN"
-    - printenv
+    - env | cut -d= -f1 | sort   # names only
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Debug output is often left in place. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Credentials are readable by anyone with access to job logs. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | Whatever the printed credentials can reach. |

## References

- GitLab Docs, "GitLab CI/CD variables", https://docs.gitlab.com/ci/variables/
- GitLab Docs, "GitLab CI/CD job token", https://docs.gitlab.com/ci/jobs/ci_job_token/
- MITRE, "CWE-532: Insertion of Sensitive Information into Log File", https://cwe.mitre.org/data/definitions/532.html

Catalogue: SEC-08, TOK-03, PLAT-06 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
