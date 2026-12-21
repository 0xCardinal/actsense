# Unpinned Python Packages

## Description

A job installs Python packages without an exact version (`pip install requests`). Each run can install a different release, and package build and import code runs with the job's variables and tokens. Requirement files, local paths, wheels and URLs are not reported.

## Vulnerable Instance

- A script runs `pip install` or `python -m pip install` with a package that has no `==` version.

```yaml
test:
  script:
    - pip install pytest requests
    - pytest
```

## Mitigation Strategies

1. **Pin exact versions**
   Use `package==1.2.3`, ideally from a lock file.

2. **Verify hashes**
   Install with `--require-hashes` from a hashed requirements file.

### Secure Version

```diff
 test:
   script:
-    - pip install pytest requests
+    - pip install --require-hashes -r requirements.lock
     - pytest
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Malicious package releases are a recurring supply-chain attack. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Package code runs with the job's credentials. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | The job and anything it builds or publishes. |

## References

- pip documentation, "Secure installs", https://pip.pypa.io/en/stable/topics/secure-installs/
- OWASP, "Top 10 CI/CD Security Risks", https://owasp.org/www-project-top-10-ci-cd-security-risks/

Catalogue: SC-13 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
