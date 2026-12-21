# Remote Include Without Integrity

## Description

An `include: remote` (or a bare URL in `include`) has no `integrity` hash. The file at that URL can change at any time with no commit in this repository, and every pipeline runs whatever it currently returns. GitLab 17.9 and later can verify a SHA-256 hash and refuse to create the pipeline if the content changed.

## Vulnerable Instance

- An include is a remote URL and sets no `integrity:`.

```yaml
include:
  - remote: https://example.com/ci/build.yml
```

## Mitigation Strategies

1. **Add an integrity hash**
   Set `integrity: sha256-<base64 digest>` for the reviewed file.

2. **Vendor the file**
   Copy it into a project you control and include it by commit SHA.

### Secure Version

```diff
 include:
   - remote: https://example.com/ci/build.yml
+    integrity: sha256-L3/GAoKaw0Arw6hDCKeKQlV1QPEgHYxGBHsH4zG1IY8=
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Requires compromise of the remote host or its content. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Arbitrary jobs and scripts in the pipeline. |
| Blast radius | ![Wide](https://img.shields.io/badge/-Wide-yellow?style=flat-square) | Every pipeline that includes the URL. |

## References

- GitLab Docs, "include:integrity", https://docs.gitlab.com/ci/yaml/#includeintegrity
- GitLab Docs, "Use CI/CD configuration from other files", https://docs.gitlab.com/ci/yaml/includes/
- MITRE, "CWE-494: Download of Code Without Integrity Check", https://cwe.mitre.org/data/definitions/494.html

Catalogue: SC-02 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
