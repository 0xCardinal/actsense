---
mode: agent
description: Adjudicate actsense GitHub Actions findings - confirm, mark false positive, or reassign severity with a CVSS 3.1 vector.
---

Follow the instructions in [the actsense validator skill](../SKILL.md) exactly.

Copy this file to `.github/prompts/actsense-validator.prompt.md` in the repository you are triaging (and the skill's `SKILL.md` next to it, adjusting the link), then run it from Copilot Chat with the actsense LLM-triage export (`/api/analyses/<id>/export?format=llm`) attached.
