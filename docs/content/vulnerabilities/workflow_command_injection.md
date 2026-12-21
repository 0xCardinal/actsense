# Workflow Command Injection

## Description

The runner scans every line a step prints for workflow commands (`::name args::value`). `set-env` and `add-path` were disabled in 2020 (see [Insecure Commands](/vulnerabilities/insecure_commands/)), but others still work on current runners: [^gh_commands]

- `::set-output name=x::value` and `::save-state` set this step's outputs and state.
- `::add-mask::value` hides any later log line containing `value`, including evidence of the attacker's own payload.
- `::stop-commands::token` turns command processing off until `::token::` is printed; `::echo::on` echoes commands to the log.

Printing a pull request title, issue body or branch name lets its author emit these commands. actsense follows untrusted values through `env:` and shell variables to `echo`, `printf`, `Write-Host` and `Write-Output` lines whose output reaches the log. It reports **high** when the printing step's outputs are used later in the workflow, and **medium** otherwise.

## Vulnerable Instance

```yaml
on: pull_request_target
jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - id: meta
        env:
          BODY: ${{ github.event.pull_request.body }}
        run: echo "Planning $BODY"
      - run: ./deploy.sh "${{ steps.meta.outputs.environment }}"
```

A pull request description with the line `::set-output name=environment::production` sets `environment` to `production`.

## Mitigation Strategies

1. **Don't print untrusted text**, or print it inside a `::stop-commands::` block with a random token.
2. **Write outputs to `$GITHUB_OUTPUT`** with a random heredoc delimiter, never with `::set-output`.
3. **Redirect untrusted text to a file** when it has to be kept.

### Secure Version

```diff
       - id: meta
         env:
           BODY: ${{ github.event.pull_request.body }}
-        run: echo "Planning $BODY"
+        run: |
+          token=$(openssl rand -hex 16)
+          echo "::stop-commands::$token"
+          echo "Planning $BODY"
+          echo "::$token::"
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Echoing pull request metadata is common. |
| Risk | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Output tampering and log hiding; higher when outputs drive later steps. |
| Blast radius | ![Moderate](https://img.shields.io/badge/-Moderate-yellow?style=flat-square) | Limited to the steps and jobs that consume the outputs. |

## References

- GitHub Docs, "Workflow commands for GitHub Actions," https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands [^gh_commands]
- GitHub Blog, "Deprecating save-state and set-output commands," https://github.blog/changelog/2022-10-11-github-actions-deprecating-save-state-and-set-output-commands/

---

[^gh_commands]: GitHub Docs, "Workflow commands for GitHub Actions," https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands
