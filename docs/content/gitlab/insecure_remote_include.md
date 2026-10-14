# Insecure Remote Include

## Description

An `include: remote` is fetched over plain HTTP. Anyone on the network path between GitLab and that host can replace the configuration and add their own jobs to the pipeline.

## Vulnerable Instance

- A remote include URL starts with `http://`.

```yaml
include:
  - remote: http://ci.example.com/build.yml
```

## Mitigation Strategies

1. **Use HTTPS with integrity**
   Fetch over `https://` and set `integrity:`.

2. **Vendor the file**
   Move it into a project you control and include it by commit SHA.

### Secure Version

```diff
 include:
-  - remote: http://ci.example.com/build.yml
+  - remote: https://ci.example.com/build.yml
+    integrity: sha256-L3/GAoKaw0Arw6hDCKeKQlV1QPEgHYxGBHsH4zG1IY8=
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Low](https://img.shields.io/badge/-Low-green?style=flat-square) | Needs a network position between GitLab and the host. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Arbitrary configuration in the pipeline. |
| Blast radius | ![Wide](https://img.shields.io/badge/-Wide-yellow?style=flat-square) | Every pipeline that includes the URL. |

## References

- GitLab Docs, "Use CI/CD configuration from other files", https://docs.gitlab.com/ci/yaml/includes/
- MITRE, "CWE-319: Cleartext Transmission of Sensitive Information", https://cwe.mitre.org/data/definitions/319.html

Catalogue: SC-03 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
