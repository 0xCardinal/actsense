# Large Parallel Matrix

## Description

A job's `parallel:matrix` expands to more than 100 jobs. Large fan-out ties up runners and raises cost for every pipeline, and when matrix dimensions come from inputs or variables, a caller can exhaust shared runner capacity for other projects.

## Vulnerable Instance

- The sum over matrix entries of the product of their value lists is greater than 100.

```yaml
test:
  script: [make test]
  parallel:
    matrix:
      - OS: [linux, windows, macos]
        NODE: [16, 18, 20, 21, 22]
        DB: [pg13, pg14, pg15, pg16, mysql8, mysql9, sqlite]
```

## Mitigation Strategies

1. **Reduce dimensions**
   Test the combinations that matter rather than the full cross product.

2. **Run the full matrix less often**
   Limit it to the default branch or a schedule.

3. **Keep matrices fixed**
   Do not derive matrix values from user input.

### Secure Version

```diff
 test:
   script: [make test]
   parallel:
     matrix:
-      - OS: [linux, windows, macos]
-        NODE: [16, 18, 20, 21, 22]
-        DB: [pg13, pg14, pg15, pg16, mysql8, mysql9, sqlite]
+      - OS: [linux]
+        NODE: [18, 20, 22]
+        DB: [pg16, mysql8]
+      - OS: [windows, macos]
+        NODE: [22]
+        DB: [sqlite]
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Low](https://img.shields.io/badge/-Low-green?style=flat-square) | Usually a cost issue rather than an attack. |
| Risk | ![Low](https://img.shields.io/badge/-Low-green?style=flat-square) | Runner exhaustion and cost. |
| Blast radius | ![Contained](https://img.shields.io/badge/-Contained-green?style=flat-square) | Shared runner capacity. |

## References

- GitLab Docs, "CI/CD YAML syntax reference", https://docs.gitlab.com/ci/yaml/

Catalogue: WF-20 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
