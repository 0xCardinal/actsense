# Unverified Download

## Description

A job downloads a file and then executes, installs or unpacks it without checking a checksum or signature. The job trusts whatever bytes the URL returns, so a compromised server, mirror or CDN changes what the build runs or ships.

## Vulnerable Instance

- A script saves a file with `curl -o`/`-O` or `wget`.
- The job then runs `chmod +x`, extracts it, installs it or executes a script.
- Nothing in the job verifies a checksum or signature (`sha256sum`, `shasum`, `gpg --verify`, `cosign verify`).

```yaml
build:
  script:
    - curl -fsSLo terraform.zip https://releases.example.com/terraform_1.9.0_linux_amd64.zip
    - unzip terraform.zip
```

## Mitigation Strategies

1. **Verify a pinned checksum**
   Compare the file's SHA-256 with a value committed in the repository.

2. **Verify signatures**
   Check the publisher's signature where one exists.

3. **Use a pinned image**
   Bake the tool into an image referenced by digest.

### Secure Version

```diff
 build:
   script:
     - curl -fsSLo terraform.zip https://releases.example.com/terraform_1.9.0_linux_amd64.zip
+    - echo "a1b2...c3d4  terraform.zip" | sha256sum -c -
     - unzip terraform.zip
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Requires compromise of the download source. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Tampered tools or inputs in the build. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | The build and what it produces. |

## References

- GitLab Docs, "Pipeline security", https://docs.gitlab.com/ci/pipeline_security/
- MITRE, "CWE-494: Download of Code Without Integrity Check", https://cwe.mitre.org/data/definitions/494.html

Catalogue: SC-16 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
