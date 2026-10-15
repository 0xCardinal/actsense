# Transitive Secrets Inherit

## Description

`secrets: inherit` hands a reusable workflow every secret its caller can see (see [Reusable Workflow Secrets Inheritance](/vulnerabilities/secrets_inherit/)). When that reusable workflow inherits them on to another, all of the top-level repository's secrets reach a workflow that its maintainers may never have reviewed, sometimes one in another repository or organisation. [^gh_reusable] Each call looks reasonable on its own; the chain is what spreads the secrets. actsense follows chains through the repository's own reusable workflows and reports **high** when the chain ends in another repository's workflow, and **medium** when it stays local.

## Vulnerable Instance

```yaml
# .github/workflows/ci.yml
jobs:
  build:
    uses: ./.github/workflows/build.yml
    secrets: inherit
```

```yaml
# .github/workflows/build.yml
on: workflow_call
jobs:
  deploy:
    uses: acme/shared-workflows/.github/workflows/deploy.yml@v1
    secrets: inherit
```

## Mitigation Strategies

1. **Declare and pass secrets by name**: List each secret under `on.workflow_call.secrets` and pass only those.
2. **Break the chain at the repository boundary**: Never `inherit` into another repository's workflow.
3. **Use environments** so deployment secrets are released only to the jobs that need them.

### Secure Version

```diff
 # .github/workflows/build.yml
-on: workflow_call
+on:
+  workflow_call:
+    secrets:
+      DEPLOY_TOKEN:
+        required: true
 jobs:
   deploy:
     uses: acme/shared-workflows/.github/workflows/deploy.yml@v1
-    secrets: inherit
+    secrets:
+      DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Requires a compromised or careless workflow somewhere in the chain. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | Every secret of the calling repository is exposed to it. |
| Blast radius | ![Wide](https://img.shields.io/badge/-Wide-yellow?style=flat-square) | All systems those secrets unlock. |

## References

- GitHub Docs, "Reusing workflows: passing secrets," https://docs.github.com/en/actions/sharing-automations/reusing-workflows#passing-inputs-and-secrets-to-a-reusable-workflow [^gh_reusable]

---

[^gh_reusable]: GitHub Docs, "Reusing workflows," https://docs.github.com/en/actions/sharing-automations/reusing-workflows
