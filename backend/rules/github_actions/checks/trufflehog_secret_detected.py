"""Secrets found by TruffleHog in the raw workflow file.

Runs the ``trufflehog`` binary when it is installed and reports nothing (with
a logged warning) when it is not. Verified secrets are critical.
"""
import json
import logging
import os
import subprocess
import tempfile

from rules.common.lines import find_line_number
from rules.registry import Rule

RULE = Rule(
    id="trufflehog_secret_detected",
    severity="high",
    severities=("critical",),
    category="Secrets & Credentials",
    blocking=True,
)

logger = logging.getLogger(__name__)


def _explanation(detector_name: str, verified: bool) -> str:
    if verified:
        return (
            f"TruffleHog detected a VERIFIED secret of type '{detector_name}' in the workflow file. "
            f"This means the secret has been verified to be a real, active credential:\n"
            f"  - The secret is exposed in the workflow file\n"
            f"  - Anyone with read access can see and use this credential\n"
            f"  - The secret is stored in git history permanently\n"
            f"  - The credential is active and can be used by attackers immediately\n\n"
            f"Immediate actions required:\n"
            f"  - Rotate/revoke this credential immediately in the target system\n"
            f"  - Review access logs for unauthorized usage\n"
            f"  - Remove the secret from the workflow file\n"
            f"  - Remove from git history if possible"
        )
    return (
        f"TruffleHog detected a potential secret of type '{detector_name}' in the workflow file. "
        f"While not verified, this pattern matches known secret formats:\n"
        f"  - The pattern matches a known secret type\n"
        f"  - This could be a real credential or a false positive\n"
        f"  - If it's a real secret, it's exposed to anyone with read access\n"
        f"  - Secrets in workflow files are stored in git history permanently\n\n"
        f"Recommended actions:\n"
        f"  - Verify if this is a real credential\n"
        f"  - If real, rotate/revoke immediately\n"
        f"  - Remove the secret from the workflow file\n"
        f"  - Use GitHub Secrets instead"
    )


def run_trufflehog(content: str):
    """Yield TruffleHog's JSON findings for ``content``; nothing if it is missing or fails."""
    tmp_file_path = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yml', delete=False) as tmp_file:
            tmp_file.write(content)
            tmp_file_path = tmp_file.name
        result = subprocess.run(
            ['trufflehog', 'filesystem', '--json', '--no-update', tmp_file_path],
            capture_output=True,
            text=True,
            timeout=30
        )
        for line in (result.stdout or "").strip().split('\n'):
            if line.strip():
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue
    except subprocess.TimeoutExpired:
        logger.warning("TruffleHog timed out scanning workflow content; skipping TruffleHog check.")
    except FileNotFoundError:
        logger.warning(
            "TruffleHog binary not found. Install it (https://github.com/trufflesecurity/trufflehog) "
            "to enable secret detection. TruffleHog check will be skipped."
        )
    except Exception:
        logger.exception("Unexpected error running TruffleHog; skipping TruffleHog check.")
    finally:
        if tmp_file_path and os.path.exists(tmp_file_path):
            try:
                os.unlink(tmp_file_path)
            except OSError:
                logger.warning("Failed to delete TruffleHog temp file: %s", tmp_file_path)


@RULE.check
def check(content=None):
    if not content:
        return []
    issues = []
    for finding in run_trufflehog(content):
        detector_name = finding.get('DetectorName', 'Unknown')
        verified = finding.get('Verified', False)
        verification_status = "verified" if verified else "unverified"
        issues.append(RULE.issue(
            f"TruffleHog detected {verification_status} secret: {detector_name}. This is a security vulnerability.",
            severity="critical" if verified else "high",
            evidence={
                "detector": detector_name,
                "verified": verified,
                "verification_status": verification_status,
                "vulnerability": _explanation(detector_name, verified),
            },
        ))
    return issues


SECRET_WORDS = ("secret", "password", "token", "key", "api_key", "credential")


@RULE.line_finder
def find_line(issue, content):
    detector = issue.get("evidence", {}).get("detector", "")
    if not detector:
        return None
    line = find_line_number(content, detector.lower().replace(" ", ""))
    for word in SECRET_WORDS:
        if line:
            break
        line = find_line_number(content, word)
    return line
