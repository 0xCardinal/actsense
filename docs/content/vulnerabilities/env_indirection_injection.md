# Env Indirection Injection

## Description

The standard fix for [Shell Injection](/vulnerabilities/shell_injection/) is to move `${{ github.event.* }}` into `env:` and use `"$VAR"` in the script, so the shell expands the value as data instead of parsing it as code. [^gh_script_injection] That only holds while the variable stays data. Passing it to something that parses its argument again (`eval "$TITLE"`, `bash -c "echo $TITLE"`, `Invoke-Expression $env:TITLE`, `python -c "...$TITLE..."`, `source <(echo "$TITLE")`) turns the attacker's text back into code. actsense follows untrusted values through workflow, job and step `env:` blocks and through shell variables assigned in the script. It reports **critical** when the workflow runs on privileged events outsiders can trigger, and **high** otherwise.

Writes of these variables to `$GITHUB_ENV`, `$GITHUB_OUTPUT` and `$GITHUB_STEP_SUMMARY` are reported by [GitHub Env Injection](/vulnerabilities/github_env_injection/), [GitHub Output Injection](/vulnerabilities/github_output_injection/) and [Step Summary Injection](/vulnerabilities/step_summary_injection/).

## Vulnerable Instance

```yaml
on:
  issue_comment:
    types: [created]
jobs:
  command:
    runs-on: ubuntu-latest
    steps:
      - env:
          COMMENT: ${{ github.event.comment.body }}
        run: |
          CMD=$(echo "$COMMENT" | sed 's#^/run ##')
          bash -c "$CMD"
```

## Mitigation Strategies

1. **Keep untrusted values as quoted arguments**: `printf '%s\n' "$COMMENT"`, never `eval` or `bash -c`.
2. **Map input to fixed commands**: Use a `case` statement over an allow-list instead of executing what was sent.
3. **Single-quote inner scripts**: `bash -c 'echo "$COMMENT"'` lets the inner shell expand the variable as data.

### Secure Version

```diff
       - env:
           COMMENT: ${{ github.event.comment.body }}
         run: |
-          CMD=$(echo "$COMMENT" | sed 's#^/run ##')
-          bash -c "$CMD"
+          case "$COMMENT" in
+            "/run tests") npm test ;;
+            "/run lint") npm run lint ;;
+            *) echo "Unknown command" ;;
+          esac
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | The env: indirection looks like the documented fix, so reviewers pass it. |
| Risk | ![Critical](https://img.shields.io/badge/-Critical-red?style=flat-square) | Arbitrary command execution with the job's token and secrets. |
| Blast radius | ![Wide](https://img.shields.io/badge/-Wide-yellow?style=flat-square) | Everything the job can reach. |

## References

- GitHub Docs, "Script injections," https://docs.github.com/en/actions/concepts/security/script-injections [^gh_script_injection]
- GitHub Security Lab, "Untrusted input," https://securitylab.github.com/resources/github-actions-untrusted-input/

---

[^gh_script_injection]: GitHub Docs, "Script injections," https://docs.github.com/en/actions/concepts/security/script-injections
