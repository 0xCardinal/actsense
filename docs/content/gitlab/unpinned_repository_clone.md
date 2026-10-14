# Unpinned Repository Clone

## Description

A job clones another repository and uses it without checking out a fixed commit. The job runs whatever that repository's default branch holds at the time, which bypasses the pinning and review that `include` and package locks provide.

## Vulnerable Instance

- A script runs `git clone` of an HTTPS or SSH URL.
- The job never checks out, resets to or fetches a full 40-character commit SHA.

```yaml
lint:
  script:
    - git clone https://gitlab.example.com/platform/lint-rules.git
    - ./lint-rules/run.sh
```

## Mitigation Strategies

1. **Check out the reviewed commit**
   Run `git -C repo checkout <full-sha>` right after cloning.

2. **Depend on a pinned artifact**
   Publish the tool as a versioned package or image instead.

3. **Use the job token**
   Clone with `CI_JOB_TOKEN` and keep the job token allowlist narrow.

### Secure Version

```diff
 lint:
   script:
     - git clone https://gitlab.example.com/platform/lint-rules.git
+    - git -C lint-rules checkout 0123456789abcdef0123456789abcdef01234567
     - ./lint-rules/run.sh
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Requires write access to, or compromise of, the cloned repository. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Unreviewed code runs in the job. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | The job's secrets and outputs. |

## References

- GitLab Docs, "GitLab CI/CD job token", https://docs.gitlab.com/ci/jobs/ci_job_token/
- MITRE, "CWE-829: Inclusion of Functionality from Untrusted Control Sphere", https://cwe.mitre.org/data/definitions/829.html

Catalogue: SC-22 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
