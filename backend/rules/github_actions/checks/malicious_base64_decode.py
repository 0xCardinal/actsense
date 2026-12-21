"""Base64-decoded content that is executed, or decodes to something malicious.

Reports decode-and-execute pipelines, and long base64 strings in run commands
whose decoded text contains download-and-run, eval or similar payloads.
"""
import base64
import re
from typing import Optional

from rules.github_actions.helpers.actions import check_composite_steps
from rules.github_actions.helpers.workflow import iter_steps
from rules.registry import Rule

RULE = Rule(
    id="malicious_base64_decode",
    severity="critical",
    category="Advanced Threats",
    locate=["run:"],
)

DECODE_PATTERNS = [
    (r'echo\s+["\']?([A-Za-z0-9+/=]+)["\']?\s*\|\s*base64\s+-d\s*\|\s*(bash|sh|zsh)\b', 'base64 decode piped to shell'),
    (r'base64\s+(-d|--decode)\b.*\|\s*(sudo\s+)?(bash|sh|zsh)\b', 'base64 decode piped to shell'),
    (r'echo\s+["\']?([A-Za-z0-9+/=]+)["\']?\s*\|\s*base64\s+--decode\s*\|\s*(bash|sh|zsh)\b', 'base64 decode piped to shell'),
    (r'eval\s*\(\s*base64\s+-d', 'eval with base64 decode'),
    (r'eval\s*\(\s*base64\s+--decode', 'eval with base64 decode'),
]
MALICIOUS_PATTERNS = [
    (r'curl\s+.*\s*\|\s*(bash|sh|zsh|python|perl)', 'curl piped to shell/interpreter'),
    (r'wget\s+.*\s*-O\s*-?\s*\|\s*(bash|sh|zsh|python|perl)', 'wget piped to shell/interpreter'),
    (r'wget\s+.*\s*\|\s*(bash|sh|zsh|python|perl)', 'wget piped to shell/interpreter'),
    (r'eval\s*\(', 'eval execution'),
    (r'exec\s*\(', 'exec execution'),
    (r'system\s*\(', 'system execution'),
    (r'subprocess\s*\.', 'subprocess execution'),
    (r'os\.system', 'os.system execution'),
    (r'rm\s+-rf\s+/', 'dangerous rm -rf /'),
    (r'mkfifo\s+.*\s*\|\s*(bash|sh|zsh)', 'mkfifo piped to shell'),
    (r'nc\s+.*\s+-e\s+', 'netcat with execute flag'),
    (r'python\s+-c\s+["\']import\s+os', 'python os import'),
    (r'powershell\s+-encodedcommand', 'powershell encoded command'),
    (r'iex\s*\(', 'powershell invoke expression'),
    (r'chmod\s+[0-7]{3,4}\s+', 'chmod with numeric permissions'),
]
BASE64_CANDIDATE = re.compile(r'["\']?([A-Za-z0-9+/=]{20,})["\']?')


def _decode(value: str) -> Optional[str]:
    """Decode a strict base64 string of at least 4 characters, or None."""
    cleaned = value.strip().strip('"\'')
    if len(cleaned) < 4 or not re.match(r'^[A-Za-z0-9+/=]+$', cleaned):
        return None
    try:
        return base64.b64decode(cleaned, validate=True).decode('utf-8', errors='ignore')
    except Exception:
        return None


def _malicious(content: str) -> Optional[str]:
    content_lower = content.lower()
    return next((d for pattern, d in MALICIOUS_PATTERNS if re.search(pattern, content_lower)), None)


@RULE.check
def check(workflow):
    issues = []
    for job_name, step in iter_steps(workflow):
        run = step.get("run", "")
        if not isinstance(run, str):
            continue
        step_name = step.get("name", "unnamed")

        for pattern, description in DECODE_PATTERNS:
            match = re.search(pattern, run, re.IGNORECASE)
            if not match:
                continue
            decoded = next((_decode(g) for g in match.groups() if g and _decode(g) is not None), None)
            malicious = _malicious(decoded) if decoded else None
            issues.append(RULE.issue(
                f"Job '{job_name}' contains {description}. This pattern can hide and execute malicious code."
                + (f" Decoded content contains: {malicious}." if malicious else ""),
                job=job_name, step=step_name,
                evidence={
                    "job": job_name,
                    "step": step_name,
                    "pattern": description,
                    "decoded_content_detected": malicious if malicious else "No malicious patterns detected in decoded content",
                },
            ))
            break

        for match in BASE64_CANDIDATE.finditer(run):
            candidate = match.group(1)
            decoded = _decode(candidate)
            malicious = _malicious(decoded) if decoded else None
            if malicious:
                issues.append(RULE.issue(
                    f"Job '{job_name}' contains a base64-encoded string that decodes to content with {malicious}. This may be an attempt to hide malicious code.",
                    job=job_name, step=step_name,
                    evidence={"job": job_name, "step": step_name, "decoded_content_detected": malicious, "base64_length": len(candidate)},
                ))
                break
    return issues


@RULE.action_check
def check_composite(action_yml, action_ref):
    return check_composite_steps(check, action_yml, action_ref)
