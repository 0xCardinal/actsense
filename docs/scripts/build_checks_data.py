#!/usr/bin/env python3
"""Build the data behind the checks explorers: one JSON file per platform.

  docs/content/vulnerabilities/ (GitHub Actions)  -> docs/data/checks.json
  docs/content/gitlab/          (GitLab CI/CD)    -> docs/data/gitlab_checks.json

Sources of truth:
  * categories and order  -> the section's _index.md (the "### Category"
    headings and their "- [Title](/<section>/slug/)" lists)
  * title and summary      -> each check's own page (H1 and the first sentence
    of its "## Description" section)
  * severities             -> each rule's Rule(...) declaration in
                              backend/rules/<platform>/checks (severity plus severities)

Run after adding or changing a check:

    python3 docs/scripts/build_checks_data.py
"""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# (docs section, backend rules platform, output file)
TARGETS = [
    ("vulnerabilities", "github_actions", "checks.json"),
    ("gitlab", "gitlab_ci", "gitlab_checks.json"),
]
# Issues raised while building the GitHub dependency graph rather than by a rule.
GRAPH_SOURCES = {"github_actions": [ROOT / "backend" / "main.py"]}
SEVERITY_ORDER = ["critical", "high", "medium", "low"]
RULE_DECLARATION = re.compile(r"^RULE = Rule\((.*?)^\)", re.S | re.M)


def emitted_severities(platform: str) -> dict:
    """Every severity each of a platform's checks can report, from its Rule(...) declaration."""
    found: dict = {}
    for path in sorted((ROOT / "backend" / "rules" / platform / "checks").glob("*.py")):
        match = RULE_DECLARATION.search(path.read_text())
        if not match:
            continue
        declaration = match.group(1)
        rule_id = re.search(r'\bid="([a-z0-9_]+)"', declaration).group(1)
        severities = {re.search(r'\bseverity="([a-z]+)"', declaration).group(1)}
        extra = re.search(r"\bseverities=\(([^)]*)\)", declaration)
        if extra:
            severities.update(re.findall(r'"([a-z]+)"', extra.group(1)))
        found.setdefault(rule_id, set()).update(severities)
    literal = re.compile(r'"type":\s*"([a-z0-9_]+)",\s*\n\s*"severity":\s*"([a-z]+)"')
    for path in GRAPH_SOURCES.get(platform, []):
        for rule_type, severity in literal.findall(path.read_text()):
            found.setdefault(rule_type, set()).add(severity)
    return found


def plain(text: str) -> str:
    text = re.sub(r"\[\^[^\]]+\]", "", text)                 # footnotes
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)    # links
    text = re.sub(r"[*_`]", "", text)                        # emphasis / code
    return re.sub(r"\s+", " ", text).strip()


def summary(markdown: str) -> str:
    match = re.search(r"^## Description\s*\n+(.+?)(?:\n\n|\n#)", markdown, re.S | re.M)
    if not match:
        # Pages without a Description heading open with an intro paragraph.
        match = re.search(r"^# [^\n]+\n+(?!#|\|)(.+?)(?:\n\n|\n#)", markdown, re.S | re.M)
    paragraph = plain(match.group(1)) if match else ""
    # Split on sentence ends, but not on an ellipsis such as "curl ... | bash".
    sentence = re.split(r"(?<!\.\.)(?<=[.!?])\s+(?=[A-Z])", paragraph)[0] if paragraph else ""
    return sentence if len(sentence) <= 170 else sentence[:167].rsplit(" ", 1)[0] + "…"


def build(section: str, platform: str, out_name: str) -> None:
    content_dir = ROOT / "docs" / "content" / section
    out = ROOT / "docs" / "data" / out_name
    severities = emitted_severities(platform)
    index = (content_dir / "_index.md").read_text()

    categories = []
    for block in re.split(r"^### ", index, flags=re.M)[1:]:
        name = block.splitlines()[0].strip()
        checks = []
        for title, slug in re.findall(r"^- \[([^\]]+)\]\(/" + section + r"/([a-z0-9_]+)/\)", block, re.M):
            page = (content_dir / f"{slug}.md").read_text()
            h1 = re.search(r"^# (.+)$", page, re.M)
            sev = sorted(severities.get(slug, set()), key=SEVERITY_ORDER.index)
            if not sev:
                raise SystemExit(f"No severity found for {slug}; is there a rule with that id?")
            checks.append({
                "slug": slug,
                "title": h1.group(1).strip() if h1 else title,
                "summary": summary(page),
                "severity": sev[0],
                "severities": sev,
            })
        categories.append({
            "name": name,
            "id": re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-"),
            "checks": checks,
        })

    totals = {s: 0 for s in SEVERITY_ORDER}
    for category in categories:
        for check in category["checks"]:
            totals[check["severity"]] += 1

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({
        "total": sum(totals.values()),
        "totals": totals,
        "categories": categories,
    }, indent=2) + "\n")
    print(f"wrote {out.relative_to(ROOT)}: {sum(totals.values())} checks, {totals}")


def main() -> None:
    for section, platform, out_name in TARGETS:
        build(section, platform, out_name)


if __name__ == "__main__":
    main()
