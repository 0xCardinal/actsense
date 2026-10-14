"""Files downloaded and then executed or unpacked without a checksum check.

The job trusts whatever bytes the URL returns; a compromised server or CDN
changes the build.
"""
import re

from rules.gitlab_ci.helpers.pipeline import iter_jobs, job_script
from rules.registry import Rule

RULE = Rule(
    id="unverified_download",
    severity="high",
    category="Supply Chain",
    locate=["curl -o", "curl -O", "--output", "--remote-name", "wget"],
)

DOWNLOAD = re.compile(r'\b(curl\b[^|]*\s(-o|-O|--output|--remote-name)\b|wget\b(?![^|]*-O\s*-))[^|]*https?://')
USE = re.compile(r'\bchmod\s+\+?[0-7]*x|\btar\s+-?[a-z]*x|\bunzip\b|\bdpkg\s+-i\b|\brpm\s+-i|\binstall\s+-m|\bsh\s+\S+\.sh\b|\./\S+')
VERIFY = re.compile(r'sha(1|256|384|512)sum|shasum|\bmd5sum\b|gpg\s+--verify|cosign\s+verify|minisign|--checksum|\bsha256:')


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        script = "\n".join(job_script(job))
        if DOWNLOAD.search(script) and USE.search(script) and not VERIFY.search(script):
            issues.append(RULE.issue(
                f"Job '{job_name}' downloads a file and uses it without verifying a checksum or signature.",
                job=job_name,
                evidence={"job": job_name},
                recommendation="Pin the version you download and verify it before use (echo \"<sha256>  file\" | sha256sum -c -), or check its signature.",
            ))
    return issues
