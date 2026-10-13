import json
import subprocess
from unittest.mock import patch

from rules.github_actions.checks.trufflehog_secret_detected import check


def _trufflehog_output(*findings):
    return subprocess.CompletedProcess(args=[], returncode=0, stdout="\n".join(json.dumps(f) for f in findings) + "\nnot json\n")


def test_reports_findings_with_severity_by_verification():
    output = _trufflehog_output({"DetectorName": "AWS", "Verified": True}, {"DetectorName": "Slack", "Verified": False})
    with patch("subprocess.run", return_value=output):
        issues = check("env:\n  KEY: x\n")
    assert [(i["severity"], i["evidence"]["detector"]) for i in issues] == [("critical", "AWS"), ("high", "Slack")]
    assert "VERIFIED secret of type 'AWS'" in issues[0]["evidence"]["vulnerability"]


def test_missing_binary_reports_nothing():
    with patch("subprocess.run", side_effect=FileNotFoundError):
        assert check("env: {}") == []


def test_no_content_skips_scan():
    with patch("subprocess.run") as run:
        assert check(None) == []
    run.assert_not_called()
