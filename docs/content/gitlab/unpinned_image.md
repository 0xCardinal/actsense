# Unpinned Image

## Description

A job or service image has no tag or uses `latest`. Each run can pull a different image, chosen by whoever pushes to that image repository, and the image runs before any of the job's script, with all of its variables. Images inherited from `default:` are reported on each job that uses them.

## Vulnerable Instance

- An `image` or `services` entry has no tag, or the tag `latest`, and no digest.

```yaml
default:
  image: node

test:
  services: [postgres:latest]
  script: [npm test]
```

## Mitigation Strategies

1. **Pin a version**
   Use a specific tag such as `node:20.11.1`.

2. **Pin by digest for sensitive jobs**
   Add `@sha256:` for jobs with secrets or deploy access.

3. **Use a trusted registry**
   Pull from an internal mirror of approved images.

### Secure Version

```diff
 default:
-  image: node
+  image: node:20.11.1

 test:
-  services: [postgres:latest]
+  services: [postgres:16.4]
   script: [npm test]
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Public tags move often; a compromised publisher moves them maliciously. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Arbitrary code runs as the job's environment. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | Every job using the image. |

## References

- GitLab Docs, "CI/CD YAML syntax reference", https://docs.gitlab.com/ci/yaml/
- GitLab Docs, "Pipeline security", https://docs.gitlab.com/ci/pipeline_security/
- OWASP, "Top 10 CI/CD Security Risks", https://owasp.org/www-project-top-10-ci-cd-security-risks/

Catalogue: SC-09 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
