# Curl Piped to Shell

## Description

A job downloads a script and pipes it straight into a shell or interpreter (`curl ... | bash`). Whatever the server returns at that moment runs with the job's variables and tokens, with no chance to review or verify it. A compromised host, CDN or DNS record turns into code execution in the pipeline.

## Vulnerable Instance

- A script pipes `curl` or `wget` output into `sh`, `bash`, `zsh`, `python`, `perl`, `ruby` or `node`, or runs `sh -c "$(curl ...)"`.

```yaml
setup:
  script:
    - curl -fsSL https://get.example.com/install.sh | bash
```

## Mitigation Strategies

1. **Download, verify, then run**
   Save the script, check its SHA-256 against a pinned value, then execute it.

2. **Install from pinned packages**
   Prefer a package manager with a pinned version, or bake the tool into a pinned image.

### Secure Version

```diff
 setup:
   script:
-    - curl -fsSL https://get.example.com/install.sh | bash
+    - curl -fsSLo install.sh https://get.example.com/v1.2.3/install.sh
+    - echo "3b2c...e1f0  install.sh" | sha256sum -c -
+    - bash install.sh
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Requires compromise of the download source. |
| Risk | ![Critical](https://img.shields.io/badge/-Critical-red?style=flat-square) | Arbitrary code execution in the job. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | The job's secrets and outputs. |

## References

- GitLab Docs, "Pipeline security", https://docs.gitlab.com/ci/pipeline_security/
- MITRE, "CWE-494: Download of Code Without Integrity Check", https://cwe.mitre.org/data/definitions/494.html

Catalogue: SC-15 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
