# AI Agent Excessive Privileges

## Description

An agent's tools decide what a successful prompt injection can do. An agent given an unrestricted shell (`allowed_tools: Bash`), told to skip its approval prompts (`--dangerously-skip-permissions`, `--yolo`, `--full-auto`, `sandbox: danger-full-access`), or run with a token that can push code, publish packages or mint cloud credentials turns one injected instruction into code execution or a commit to the repository. [^owasp_llm06] This rule reports those capabilities wherever an agent runs: **high** on events outsiders can trigger, **medium** elsewhere, because the files and dependencies an agent reads can carry instructions too.

## Vulnerable Instance

- A step runs a coding agent (action or CLI).
- It has an unrestricted shell, approvals switched off, accepts non-write users, or the job's token has write access to `contents`, `actions`, `packages`, `id-token`, `deployments` or `pull-requests`.

```yaml
on:
  issue_comment:
    types: [created]
jobs:
  agent:
    runs-on: ubuntu-latest
    permissions: write-all
    steps:
      - uses: actions/checkout@v4
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
          allowed_tools: "Bash,Edit,Write"
```

## Mitigation Strategies

1. **Allow specific commands, not a shell**: `Bash(npm test)` instead of `Bash`; keep approval prompts on.
2. **Read-only token for the agent job**: Let a separate job without an agent push, label or publish the agent's result after checks.
3. **No extra secrets**: The model key is the only secret an agent job should see.
4. **Run on trusted triggers**: Prefer `workflow_dispatch` or maintainer-only commands over events any outsider can fire.

### Secure Version

```diff
 jobs:
   agent:
     runs-on: ubuntu-latest
-    permissions: write-all
+    permissions:
+      contents: read
+      pull-requests: write
     steps:
       - uses: actions/checkout@v4
       - uses: anthropics/claude-code-action@v1
         with:
           anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
-          allowed_tools: "Bash,Edit,Write"
+          allowed_tools: "Bash(npm test),Read,Edit"
```

## Impact

| Dimension | Severity | Notes |
| --- | --- | --- |
| Likelihood | ![Medium](https://img.shields.io/badge/-Medium-yellow?style=flat-square) | Exploiting it needs an injection to reach the agent first, which untrusted triggers make easy. |
| Risk | ![High](https://img.shields.io/badge/-High-orange?style=flat-square) | The capabilities listed are exactly what an attacker needs for code execution or repository writes. |
| Blast radius | ![Wide](https://img.shields.io/badge/-Wide-yellow?style=flat-square) | Write tokens reach the default branch, releases and packages. |

## References

- OWASP, "LLM06: Excessive Agency," https://genai.owasp.org/llmrisk/llm062025-excessive-agency/ [^owasp_llm06]
- Anthropic, "Claude Code settings and permissions," https://docs.anthropic.com/en/docs/claude-code/settings

---

[^owasp_llm06]: OWASP, "LLM06: Excessive Agency," https://genai.owasp.org/llmrisk/llm062025-excessive-agency/
