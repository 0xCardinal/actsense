"""Artifacts kept for more than 90 days, or forever.

Build outputs, and anything sensitive inside them, stay downloadable long
after anyone needs them.
"""
import re

from rules.gitlab_ci.helpers.pipeline import iter_jobs
from rules.registry import Rule

RULE = Rule(
    id="long_artifact_expiry",
    severity="low",
    category="Artifacts & Cache",
    locate=["expire_in"],
)

UNIT_DAYS = {"s": 1 / 86400, "sec": 1 / 86400, "second": 1 / 86400, "m": 1 / 1440, "min": 1 / 1440, "minute": 1 / 1440,
             "h": 1 / 24, "hr": 1 / 24, "hour": 1 / 24, "d": 1, "day": 1, "w": 7, "wk": 7, "week": 7,
             "mo": 30, "mos": 30, "month": 30, "y": 365, "yr": 365, "year": 365}


def days(expire_in: str):
    """Length of a GitLab duration ("1 week", "3 mos", "never") in days, or None if unparsable."""
    text = expire_in.strip().lower()
    if text == "never":
        return float("inf")
    total, found = 0.0, False
    for amount, unit in re.findall(r'(\d+(?:\.\d+)?)\s*([a-z]+)', text):
        unit = unit.rstrip("s") if unit.rstrip("s") in UNIT_DAYS else unit
        if unit in UNIT_DAYS:
            total += float(amount) * UNIT_DAYS[unit]
            found = True
    return total if found else None


@RULE.pipeline_check
def check(pipeline):
    issues = []
    for job_name, job in iter_jobs(pipeline):
        artifacts = job.get("artifacts")
        expire_in = artifacts.get("expire_in") if isinstance(artifacts, dict) else None
        length = days(str(expire_in)) if expire_in is not None else None
        if length is not None and length > 90:
            issues.append(RULE.issue(
                f"Job '{job_name}' keeps its artifacts for {expire_in}.",
                job=job_name,
                evidence={"job": job_name, "expire_in": str(expire_in)},
                recommendation="Set expire_in to the shortest period anyone needs the artifacts (days to weeks). Publish release outputs to the package or container registry instead.",
            ))
    return issues
