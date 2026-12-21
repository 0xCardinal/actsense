# Input Interpolation in Script

## Description

A job interpolates a CI/CD input into its script with `$[[ inputs.name ]]`. GitLab substitutes inputs into the configuration text before the job is created, so the value becomes part of the shell command itself rather than data the command receives. An input containing quotes, `;`, `&&` or `$( )` runs additional commands with the job's variables, tokens and runner access. Inputs come from whoever includes the configuration or runs the pipeline with inputs, which is often a wider group than the people who wrote the job.

## Vulnerable Instance

- A job's `script`, `before_script` or `after_script` contains `$[[ inputs.<name> ]]`.
- The input is a free-form string, or is set by people outside the team that owns the job.

```yaml
spec:
  inputs:
    target:
      default: all
---
build:
  script:
    - make $[[ inputs.target ]]
```

## Mitigation Strategies

1. **Pass the input through a variable**
   Assign it in `variables:` and use the quoted variable in the script. The shell then treats the value as a single argument.

2. **Constrain the input**
   Give the input `options:` or a `regex:` so only expected values are accepted when the pipeline is created.

3. **Avoid building commands from text**
   Never pass input-derived text to `eval`, `sh -c` or generated scripts.

### Secure Version

```diff
 spec:
   inputs:
     target:
       default: all
+      options: [all, docs, release]
 ---
 build:
+  variables:
+    TARGET: $[[ inputs.target ]]
   script:
-    - make $[[ inputs.target ]]
+    - make "$TARGET"
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Requires someone who can set inputs to supply a malicious value; components are often included by many projects. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Arbitrary command execution inside the job, with its secrets and job token. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | Everything the job can reach: its variables, artifacts, registries and deployment targets. |

## References

- GitLab Docs, "CI/CD inputs", https://docs.gitlab.com/ci/inputs/
- GitLab Docs, "Pipeline security", https://docs.gitlab.com/ci/pipeline_security/
- MITRE, "CWE-78: OS Command Injection", https://cwe.mitre.org/data/definitions/78.html

Catalogue: WF-05 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
