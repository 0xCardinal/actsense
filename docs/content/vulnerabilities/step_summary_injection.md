# Step Summary Injection

## Description

Anything a step appends to `$GITHUB_STEP_SUMMARY` is rendered as GitHub-flavoured Markdown on the workflow run page. [^gh_summary] When the text comes from a pull request title, an issue body or a branch name, the author controls what maintainers see there: misleading "all checks passed" banners, links to phishing pages, or images that call out to the attacker's server whenever the summary is viewed. It does not run code, so actsense reports it as **low**.

## Vulnerable Instance

```yaml
on: pull_request_target
jobs:
  summary:
    runs-on: ubuntu-latest
    steps:
      - env:
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "## Checks for $TITLE" >> "$GITHUB_STEP_SUMMARY"
```

## Mitigation Strategies

1. **Fence untrusted text**: Write it inside a fenced code block so Markdown is not rendered.
2. **Escape Markdown and HTML** before writing it.
3. **Leave it out**: Link to the pull request by number instead of repeating its title.

### Secure Version

```diff
       - env:
           TITLE: ${{ github.event.pull_request.title }}
-        run: echo "## Checks for $TITLE" >> "$GITHUB_STEP_SUMMARY"
+        run: |
+          echo "## Checks for #${{ github.event.pull_request.number }}" >> "$GITHUB_STEP_SUMMARY"
+          printf '```text\n%s\n```\n' "$TITLE" >> "$GITHUB_STEP_SUMMARY"
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Summaries that echo pull request metadata are common. |
| Risk | ![Low](https://img.shields.io/badge/-Low-green?style=flat-square) | Content spoofing and tracking, not code execution. |
| Blast radius | ![Narrow](https://img.shields.io/badge/-Narrow-green?style=flat-square) | People who view the run page. |

## References

- GitHub Docs, "Adding a job summary," https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#adding-a-job-summary [^gh_summary]

---

[^gh_summary]: GitHub Docs, "Adding a job summary," https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#adding-a-job-summary
