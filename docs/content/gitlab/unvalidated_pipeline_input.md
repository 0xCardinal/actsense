# Unvalidated Pipeline Input

## Description

A `spec:inputs` entry is a free-form string with no `options:` or `regex:`. Any caller can pass any text, so an input meant to select an environment, version or target can carry unexpected values, shell syntax or paths. How dangerous that is depends on where the input is used; [Input Interpolation in Script](/gitlab/input_interpolation_in_script/) reports the most direct sink.

## Vulnerable Instance

- The configuration has a `spec:inputs` header.
- An input has type `string` (the default) and neither `options:` nor `regex:`.

```yaml
spec:
  inputs:
    environment:
      default: staging
---
deploy:
  script:
    - ./deploy.sh --env "$[[ inputs.environment ]]"
```

## Mitigation Strategies

1. **List the allowed values**
   Use `options:` for inputs that select from a fixed set, such as environments.

2. **Validate the format**
   Use `regex:` for free-form values such as versions (`^v\d+\.\d+\.\d+$`).

3. **Use stricter types**
   Declare `type: boolean` or `type: number` where the value is not really a string.

### Secure Version

```diff
 spec:
   inputs:
     environment:
       default: staging
+      options: [staging, production]
 ---
 deploy:
   script:
     - ./deploy.sh --env "$[[ inputs.environment ]]"
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Depends on who can run the pipeline or include the component. |
| Risk | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Unexpected values reach scripts, rules or deployment targets. |
| Blast radius | ![Contained](https://img.shields.io/badge/-Contained-green?style=flat-square) | Limited to the jobs that use the input. |

## References

- GitLab Docs, "CI/CD inputs", https://docs.gitlab.com/ci/inputs/
- GitLab Docs, "CI/CD YAML syntax reference", https://docs.gitlab.com/ci/yaml/

Catalogue: WF-06 in the [GitLab CI/CD coverage map](/gitlab/coverage/).
