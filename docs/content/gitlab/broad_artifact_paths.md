# Broad Artifact Paths

## Description

A job uploads the whole workspace (`.`, `*`, `**`, `$CI_PROJECT_DIR`) or every untracked file (`untracked: true`) as artifacts. Everything in the build directory becomes downloadable, including generated configuration, credentials written to disk by tools, and files that were never meant to ship.

## Vulnerable Instance

- `artifacts:paths` contains `.`, `./`, `*`, `**`, `**/*` or `$CI_PROJECT_DIR`.
- Or `artifacts:untracked` is `true`.

```yaml
build:
  script: [make]
  artifacts:
    paths: [.]
```

## Mitigation Strategies

1. **List exact outputs**
   Upload only what later jobs or users need, such as `dist/app.tar.gz`.

2. **Exclude sensitive files**
   Use `artifacts:exclude` for anything that must not leave the job.

3. **Restrict and expire**
   Set `artifacts:access` and a short `expire_in`.

### Secure Version

```diff
 build:
   script: [make]
   artifacts:
-    paths: [.]
+    paths: [dist/app.tar.gz]
+    expire_in: 1 week
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Anyone who can download the job's artifacts. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Credentials and private files leak. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | Whatever the leaked files grant. |

## References

- GitLab Docs, "Job artifacts", https://docs.gitlab.com/ci/jobs/job_artifacts/
- MITRE, "CWE-532: Insertion of Sensitive Information into Log File", https://cwe.mitre.org/data/definitions/532.html

Catalogue: ART-01 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
